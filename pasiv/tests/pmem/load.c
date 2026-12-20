// One pinned caller per vCPU. Exercise a non-boot CPU alone, then race
// all CPUs twice, returning to the first page to check cache invalidation.
#define _GNU_SOURCE
#include <err.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile unsigned char *gate;
static pthread_barrier_t start;
static int cpus, round_id;

static void *load(void *arg)
{
    int cpu = (intptr_t)arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set))
        err(1, "pin CPU %d", cpu);
    pthread_barrier_wait(&start);

    // An interrupt releases the host fault with a zero placeholder.
    // A sibling may see it before the VMM has stopped every vCPU.
    unsigned char result;
    while (!(result = gate[(round_id % 2) * 4096]))
        __builtin_ia32_pause();
    return (void *)(uintptr_t)result;
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 1;
    cpus = atoi(argv[2]);
    if (cpus < 1 || cpus > CPU_SETSIZE || sysconf(_SC_NPROCESSORS_ONLN) != cpus)
        errx(1, "unexpected CPU count");
    int fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0)
        err(1, "open");
    gate = mmap(NULL, 8192, PROT_READ, MAP_SHARED, fd,
                strtoull(argv[1], NULL, 0) + (2 << 20) - 8192);
    if (gate == MAP_FAILED)
        err(1, "mmap");
    pthread_t workers[CPU_SETSIZE];
    for (round_id = 0; round_id < 3; round_id++) {
        int first = round_id ? 0 : cpus - 1;
        if (pthread_barrier_init(&start, NULL, cpus - first))
            errx(1, "barrier");
        for (int i = first; i < cpus; i++)
            if (pthread_create(&workers[i], NULL, load, (void *)(intptr_t)i))
                errx(1, "worker %d", i);
        void *value = NULL;
        for (int i = first; i < cpus; i++) {
            void *result;
            if (pthread_join(workers[i], &result) || (value && value != result))
                errx(1, "inconsistent result on CPU %d", i);
            value = result;
        }
        pthread_barrier_destroy(&start);
        printf("round %d callers %d result 0x%02x\n", round_id, cpus - first,
               (unsigned)(uintptr_t)value);
        fflush(stdout);
    }
    return 0;
}
