// The initrd has no dmsetup. Assemble the immutable runtime EROFS from
// its metadata and the shared arena, then leave the mount to StoreFS.
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <sys/ioctl.h>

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
    check(mount("/run/pasiv-runtime", "/nix/store", "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, "dax=always"), "runtime mount");
    return 0;
}
