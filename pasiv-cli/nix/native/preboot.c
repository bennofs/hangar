// The initrd has no dmsetup. Assemble the immutable runtime EROFS from
// its metadata and the shared arena. If StoreFS is already mounted at
// /nix/store (as in nix/seed checkpoints), route the runtime directly
// into StoreFS as bootstrap entries instead of over-mounting /nix/store.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define STORE_UPDATE 0x4010b704U
#define STORE_BOOTSTRAP 1U
#define RUNTIME_MNT "/run/pasiv-runtime-mnt"
#define PREMOUNTED_MARKER "/run/pasiv-store-premounted"

struct store_batch {
    uint64_t entries;
    uint32_t count;
    uint32_t reserved;
};

struct store_entry {
    int32_t fd;
    uint32_t flags;
    char name[256];
    uint64_t data_offset;
};

_Static_assert(sizeof(struct store_batch) == 16, "store_batch size");
_Static_assert(sizeof(struct store_entry) == 272, "store_entry size");

static union { struct dm_ioctl h; char bytes[4096]; } buf;
static void check(int rc, const char *what) {
    if (rc < 0) { perror(what); exit(1); }
}
static unsigned long long sectors(char *value) {
    char *end;
    unsigned long long n = strtoull(value, &end, 10);
    if (*end || !n || n >= (1ULL << 44) || n % 4096) exit(2);
    return n / 512;
}
static void header(void) {
    memset(&buf, 0, sizeof(buf));
    buf.h.version[0] = 4;
    buf.h.data_size = sizeof(buf);
    buf.h.data_start = sizeof(buf.h);
    buf.h.flags = DM_READONLY_FLAG;
    strcpy(buf.h.name, "pasiv-runtime");
}
static int is_store_name(const char *s) {
    static const char base32[] = "0123456789abcdfghijklmnpqrsvwxyz";
    size_t n = strlen(s);
    if (n < 34 || n > 244 || s[32] != '-') return 0;
    for (size_t i = 0; i < 32; i++) {
        if (!strchr(base32, s[i])) return 0;
    }
    for (size_t i = 33; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') ||
                 c == '+' || c == '.' || c == '_' || c == '?' || c == '=' || c == '-';
        if (!ok) return 0;
    }
    return 1;
}
static void route_into_storefs(int dm_fd, int store_fd) {
    if (mkdir(RUNTIME_MNT, 0700) < 0 && errno != EEXIST) check(-1, "mkdir runtime mnt");
    check(mount("/run/pasiv-runtime", RUNTIME_MNT, "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, "dax=always"), "runtime mount");
    // Defer removal so the dm device cleans up automatically once the mount dies.
    header();
    buf.h.flags = DM_DEFERRED_REMOVE;
    (void)ioctl(dm_fd, DM_DEV_REMOVE, &buf);
    (void)unlink("/run/pasiv-runtime");

    DIR *dir = opendir(RUNTIME_MNT);
    if (!dir) check(-1, "opendir runtime");
    int erofs_fd = dirfd(dir);
    size_t cap = 64, count = 0;
    struct store_entry *entries = malloc(cap * sizeof(*entries));
    if (!entries) { perror("malloc routes"); exit(1); }

    errno = 0;
    for (struct dirent *de; (de = readdir(dir)) != NULL; errno = 0) {
        if (!is_store_name(de->d_name)) continue;
        if (count == cap) {
            cap *= 2;
            struct store_entry *next = realloc(entries, cap * sizeof(*entries));
            if (!next) { perror("realloc routes"); exit(1); }
            entries = next;
        }
        struct store_entry *e = &entries[count++];
        memset(e, 0, sizeof(*e));
        e->fd = erofs_fd;
        e->flags = STORE_BOOTSTRAP;
        strcpy(e->name, de->d_name);
    }
    if (errno) check(-1, "readdir runtime");

    struct store_batch batch = {
        .entries = (uint64_t)(uintptr_t)entries,
        .count = (uint32_t)count,
        .reserved = 0,
    };
    check(ioctl(store_fd, STORE_UPDATE, &batch), "storefs bootstrap routes");
    free(entries);
    closedir(dir);
    check(umount2(RUNTIME_MNT, MNT_DETACH), "detach runtime");
    (void)rmdir(RUNTIME_MNT);

    int marker = open(PREMOUNTED_MARKER, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    check(marker, "premounted marker");
    close(marker);
}
int main(int argc, char **argv) {
    if (argc != 5) return 2;
    struct stat st;
    check(stat(argv[1], &st), "stat pmem");
    if (!S_ISBLK(st.st_mode)) return 2;
    unsigned long long offset = sectors(argv[2]), meta = sectors(argv[3]), data = sectors(argv[4]);
    int fd = open("/dev/mapper/control", O_RDWR);
    check(fd, "mapper control");
    header();
    check(ioctl(fd, DM_DEV_CREATE, &buf), "create runtime");
    dev_t dev = buf.h.dev;
    header();
    buf.h.target_count = 2;
    char *p = buf.bytes + buf.h.data_start;
    for (int i = 0; i < 2; i++) {
        struct dm_target_spec *t = (void *)p;
        t->sector_start = i ? meta : 0;
        t->length = i ? data : meta;
        strcpy(t->target_type, "linear");
        int n = sprintf((char *)(t+1), "%u:%u %llu", major(st.st_rdev), minor(st.st_rdev), i ? 0ULL : offset);
        t->next = (sizeof(*t) + n + 8) & ~7U;
        p += t->next;
    }
    check(ioctl(fd, DM_TABLE_LOAD, &buf), "load runtime");
    header();
    check(ioctl(fd, DM_DEV_SUSPEND, &buf), "resume runtime");
    check(mknod("/run/pasiv-runtime", S_IFBLK | 0600, dev), "runtime node");

    int store = open("/nix/store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct store_batch probe = {0};
    if (store >= 0 && ioctl(store, STORE_UPDATE, &probe) == 0) {
        route_into_storefs(fd, store);
        close(store);
        return 0;
    }
    if (store >= 0) close(store);
    check(mount("/run/pasiv-runtime", "/nix/store", "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, "dax=always"), "runtime mount");
    return 0;
}
