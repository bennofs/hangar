// Disposable initramfs benchmark. Never run this as a normal host process.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr)                                                            \
    do {                                                                       \
        if ((expr) < 0) {                                                      \
            perror(#expr);                                                     \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static long long now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t));
    return 1000000000LL * t.tv_sec + t.tv_nsec;
}
static int compare(const void *a, const void *b) {
    long long x = *(const long long *)a, y = *(const long long *)b;
    return (x > y) - (x < y);
}

// Model the cost of resolving a working set from the original source directory.
// The child knows the names here. Transparent lookup needs kernel support.
static int mounts[10000];
static void attach_working_set(int count) {
    CHECK(mount(NULL, "/store", NULL, MS_PRIVATE, NULL));
    for (int i = 0; i < count; i++) {
        char dst[64];
        snprintf(dst, sizeof dst, "/store/%d", i);
        char name[32];
        snprintf(name, sizeof name, "/src/%d", i);
        int fd = open_tree(AT_FDCWD, name, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
        CHECK(fd);
        CHECK(move_mount(fd, "", AT_FDCWD, dst, MOVE_MOUNT_F_EMPTY_PATH));
        close(fd);
        struct stat src, target;
        CHECK(fstat(mounts[i], &src));
        CHECK(stat(dst, &target));
        if (src.st_dev != target.st_dev || src.st_ino != target.st_ino)
            _exit(4);
    }
}

static void measure(const char *mode, int n, int working_set) {
    long long samples[51];
    for (int k = 0; k < 51; k++) {
        int f[2], status;
        CHECK(pipe(f));
        int pid = fork();
        CHECK(pid);
        if (!pid) {
            close(f[0]);
            long long start = now();
            CHECK(unshare(CLONE_NEWNS));
            if (working_set)
                attach_working_set(working_set);
            long long elapsed = now() - start;
            CHECK(write(f[1], &elapsed, sizeof elapsed));
            _exit(0);
        }
        close(f[1]);
        if (read(f[0], &samples[k], sizeof samples[k]) != sizeof samples[k])
            exit(2);
        close(f[0]);
        CHECK(waitpid(pid, &status, 0));
        if (status)
            exit(3);
        usleep(15000);
    }
    qsort(samples, 51, sizeof samples[0], compare);
    printf("%s %d median_us=%.1f p95_us=%.1f\n", mode, n, samples[25] / 1e3,
           samples[48] / 1e3);
}

int main(void) {
    if (getpid() != 1)
        return 1;
    setbuf(stdout, NULL);
    struct rlimit lim = {16384, 16384};
    CHECK(setrlimit(RLIMIT_NOFILE, &lim));
    CHECK(mkdir("/store", 0755));
    CHECK(mkdir("/src", 0755));
    CHECK(mount("tmpfs", "/store", "tmpfs", 0, NULL));
    CHECK(mount(NULL, "/store", NULL, MS_SHARED, NULL));

    const int steps[] = {0, 100, 1000, 5000, 10000};
    for (int phase = 0; phase < 2; phase++) {
        int n = 0;
        for (unsigned j = 0; j < sizeof steps / sizeof steps[0]; j++) {
            for (; n < steps[j]; n++) {
                char src[64], dst[64];
                snprintf(src, sizeof src, "/src/%d", n);
                snprintf(dst, sizeof dst, "/store/%d", n);
                if (!phase) {
                    CHECK(mkdir(src, 0755));
                    CHECK(mkdir(dst, 0755));
                    mounts[n] = open_tree(AT_FDCWD, src,
                                          OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
                    CHECK(mounts[n]);
                } else {
                    CHECK(move_mount(mounts[n], "", AT_FDCWD, dst,
                                     MOVE_MOUNT_F_EMPTY_PATH));
                }
            }
            measure(phase ? "attached" : "detached", n, 0);
            if (!phase && n >= 100)
                measure("attach-32", n, 32);
        }
    }
    CHECK(reboot(RB_POWER_OFF));
}
