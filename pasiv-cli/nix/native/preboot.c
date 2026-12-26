// Assemble the immutable runtime in the initrd. The PMEM volume is one EROFS
// filesystem, and each release has a hidden directory with its closure. Show
// it in /nix/store. VMs cloned from a seed already have an extrofs mounted
// there. Others get a bind mount, which the client later covers with one.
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

#define RUNTIME_MNT "/run/pasiv-runtime-mnt"

// See extrofs.h in the Pasiv guest.
struct extrofs_reload {
    int32_t fd;
    uint32_t reserved;
    uint64_t nid;
};
#define EXTROFS_RELOAD _IOW(0xb8, 1, struct extrofs_reload)

static void check(int rc, const char *what) {
    if (rc < 0) { perror(what); exit(1); }
}
int main(int argc, char **argv) {
    // A nonzero end belongs to releases with their own image and helper.
    if (argc != 5 || strcmp(argv[4], "0")) return 2;
    char release[96];
    if (!*argv[2] || strspn(argv[2], "0123456789") != strlen(argv[2]) || strlen(argv[2]) > 20) return 2;
    snprintf(release, sizeof(release), RUNTIME_MNT "/.release-%s", argv[2]);

    if (mkdir(RUNTIME_MNT, 0700) < 0 && errno != EEXIST) check(-1, "mkdir runtime mnt");
    check(mount(argv[1], RUNTIME_MNT, "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, "dax=always"), "volume mount");
    int volume = open(RUNTIME_MNT, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check(volume, "open volume");
    // An inode number is the position in units of 32 bytes.
    struct extrofs_reload reload = {.fd = volume, .nid = strtoull(argv[2], NULL, 10) / 32};
    int store = open("/nix/store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (store < 0 || ioctl(store, EXTROFS_RELOAD, &reload) < 0) {
        if (store >= 0 && errno != ENOTTY) check(-1, "runtime reload");
        // A bind mount keeps the flags of the mount it was cloned from.
        check(mount(release, "/nix/store", NULL, MS_BIND, NULL), "runtime mount");
    }
    if (store >= 0) close(store);
    close(volume);
    check(umount2(RUNTIME_MNT, MNT_DETACH), "detach runtime");
    (void)rmdir(RUNTIME_MNT);
    return 0;
}
