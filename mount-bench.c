// SPDX-License-Identifier: GPL-2.0
// Run as root in a disposable guest or via unshare -Ur with /mnt and /proc.
#define _GNU_SOURCE
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if ((expr) == -1) err(1, "%s", #expr); } while (0)
enum { samples = 31, warmup = 4 };

static uint64_t now(void)
{
	struct timespec t;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &t));
	return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static int compare(const void *p, const void *q)
{
	uint64_t a = *(const uint64_t *)p, b = *(const uint64_t *)q;
	return (a > b) - (a < b);
}

static double median(uint64_t *v)
{
	qsort(v, samples, sizeof(*v), compare);
	return v[samples / 2] / 1e6;
}

static void bind_dir(int i)
{
	char src[64], dst[64];
	snprintf(src, sizeof(src), "source/%d", i);
	snprintf(dst, sizeof(dst), "store/%d", i);
	CHECK(mkdir(src, 0700));
	CHECK(mkdir(dst, 0700));
	CHECK(mount(src, dst, NULL, MS_BIND, NULL));
}

static void verify_lifetime(void)
{
	struct stat a, b;
	int ns, fd, file;

	CHECK(ns = open("/proc/self/ns/mnt", O_RDONLY));
	CHECK(unshare(CLONE_NEWNS));
	CHECK(fd = open("store/0", O_DIRECTORY));
	if (umount("store/0") != -1 || errno != EBUSY)
		errx(1, "open directory did not keep its mount busy");
	CHECK(umount("store/1"));
	CHECK(umount2("store/0", MNT_DETACH));
	CHECK(stat("store/0", &a));
	CHECK(stat("source/0", &b));
	if (a.st_dev == b.st_dev)
		errx(1, "detach did not expose the original directory");
	CHECK(setns(ns, CLONE_NEWNS));
	// setns changes the root but leaves the old working directory pinned.
	CHECK(chdir("/mnt"));
	CHECK(close(ns));
	// Let the other mounts be reclaimed before using the detached one.
	usleep(200000);
	CHECK(file = openat(fd, "probe", O_WRONLY | O_CREAT | O_EXCL, 0600));
	CHECK(close(file));
	CHECK(stat("store/0/probe", &a));
	CHECK(stat("source/0/probe", &b));
	if (a.st_dev != b.st_dev || a.st_ino != b.st_ino)
		errx(1, "wrong backing inode");
	CHECK(unlinkat(fd, "probe", 0));
	CHECK(close(fd));
}

static void measure(int n, uint64_t *elapsed)
{
	uint64_t clone[samples], total[samples];
	for (int i = -warmup; i < samples; i++) {
		int status;
		uint64_t start = now();
		pid_t child = fork();
		CHECK(child);
		if (!child) {
			uint64_t before = now();
			CHECK(unshare(CLONE_NEWNS));
			*elapsed = now() - before;
			_exit(0);
		}
		CHECK(waitpid(child, &status, 0));
		uint64_t end = now();
		if (!WIFEXITED(status) || WEXITSTATUS(status))
			errx(1, "child failed (status %#x)", status);
		if (i >= 0) {
			clone[i] = *elapsed;
			total[i] = end - start;
		}
	}
	printf("%d %.4f %.4f\n", n, median(clone), median(total));
	fflush(stdout);
}

int main(void)
{
	const int counts[] = { 0, 27, 28, 29, 31, 32, 33, 1000, 5000, 10000, 20000 };
	int n = 0;
	uint64_t *elapsed = mmap(NULL, sizeof(*elapsed), PROT_READ | PROT_WRITE,
				MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (elapsed == MAP_FAILED)
		err(1, "mmap");
	CHECK(unshare(CLONE_NEWNS));
	CHECK(mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL));
	CHECK(mount("tmpfs", "/mnt", "tmpfs", 0, NULL));
	CHECK(chdir("/mnt"));
	CHECK(mkdir("source", 0700));
	CHECK(mkdir("store", 0700));
	CHECK(mount("tmpfs", "source", "tmpfs", 0, NULL));
	puts("binds unshare_ms fork_to_wait_ms");
	for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
		while (n < counts[i])
			bind_dir(n++);
		if (n == 1000)
			verify_lifetime();
		measure(n, elapsed);
	}
	puts("PASS");
	return 0;
}
