// Assemble the immutable runtime in the initrd. The PMEM volume is one EROFS
// filesystem, and each release has a hidden directory with its closure. If
// StoreFS is already mounted at /nix/store (as in nix/seed checkpoints),
// route the runtime directly into StoreFS as bootstrap entries instead of
// over-mounting /nix/store.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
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
    uint64_t nid;
};

_Static_assert(sizeof(struct store_batch) == 16, "store_batch size");
_Static_assert(sizeof(struct store_entry) == 272, "store_entry size");

static void check(int rc, const char *what) {
    if (rc < 0) { perror(what); exit(1); }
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
static void route_into_storefs(const char *release, int store_fd) {
    DIR *dir = opendir(release);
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

    int marker = open(PREMOUNTED_MARKER, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    check(marker, "premounted marker");
    close(marker);
}
int main(int argc, char **argv) {
    // A nonzero end belongs to releases with their own image and helper.
    if (argc != 5 || strcmp(argv[4], "0")) return 2;
    char release[96];
    if (!*argv[2] || strspn(argv[2], "0123456789") != strlen(argv[2]) || strlen(argv[2]) > 20) return 2;
    snprintf(release, sizeof(release), RUNTIME_MNT "/.release-%s", argv[2]);

    if (mkdir(RUNTIME_MNT, 0700) < 0 && errno != EEXIST) check(-1, "mkdir runtime mnt");
    check(mount(argv[1], RUNTIME_MNT, "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, "dax=always"), "volume mount");
    int store = open("/nix/store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct store_batch probe = {0};
    if (store >= 0 && ioctl(store, STORE_UPDATE, &probe) == 0) {
        route_into_storefs(release, store);
    } else {
        // A bind mount keeps the flags of the mount it was cloned from.
        check(mount(release, "/nix/store", NULL, MS_BIND, NULL), "runtime mount");
    }
    if (store >= 0) close(store);
    check(umount2(RUNTIME_MNT, MNT_DETACH), "detach runtime");
    (void)rmdir(RUNTIME_MNT);
    return 0;
}
