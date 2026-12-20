// Leave the triggering READ outstanding
// while dispatching other requests, including its matching INTERRUPT.
#define FUSE_USE_VERSION 35
#include <fuse_lowlevel.h>
#include <err.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SIZE (2 << 20)
#define PAGE 4096
#define TARGET (SIZE - 2 * PAGE)
#define GATE 2

static fuse_req_t pending;
static off_t current = -1;
static char result;

static void setup(void *data, struct fuse_conn_info *conn)
{
    conn->max_readahead = 0;
    conn->no_interrupt = 0;
}

static struct stat attributes(fuse_ino_t ino)
{
    if (ino == FUSE_ROOT_ID)
        return (struct stat){.st_ino = ino, .st_mode = S_IFDIR | 0755, .st_nlink = 2};
    return (struct stat){.st_ino = ino, .st_mode = S_IFREG | 0600,
                         .st_nlink = 1, .st_size = SIZE};
}

static void lookup(fuse_req_t req, fuse_ino_t parent, const char *name)
{
    if (parent != FUSE_ROOT_ID || strcmp(name, "gate")) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    struct fuse_entry_param entry = {.ino = GATE, .attr = attributes(GATE)};
    fuse_reply_entry(req, &entry);
}

static void getattr_gate(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi)
{
    struct stat attr = attributes(ino);
    fuse_reply_attr(req, &attr, 0);
}

static void read_gate(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off,
                      struct fuse_file_info *fi)
{
    if ((off != TARGET && off != TARGET + PAGE) || size != PAGE || pending) {
        fuse_reply_err(req, EIO);
        return;
    }
    if (off == current) {
        char page[PAGE] = {result};
        if (fuse_reply_buf(req, page, PAGE))
            errx(1, "reply failed");
        return;
    }
    current = off;
    result = 0;
    pending = req;
    printf("fault %ld\n", (off - TARGET) / PAGE);
}

// KVM can dirty a writable mapping even for a guest load. Invalidating
// it may synchronously request writeback, so keep dispatching FUSE I/O.
// Gate contents are generated from the current round, never persisted.
static void write_gate(fuse_req_t req, fuse_ino_t ino, const char *buf,
                       size_t size, off_t off, struct fuse_file_info *fi)
{
    fuse_reply_write(req, size);
}

static void *invalidate(void *session)
{
    if (fuse_lowlevel_notify_inval_inode(session, GATE, TARGET, 2 * PAGE))
        errx(1, "cannot invalidate gate");
    puts("ready");
    return NULL;
}

int main(int argc, char **argv)
{
    struct fuse_args args = FUSE_ARGS_INIT(1, argv);
    const struct fuse_lowlevel_ops ops = {
        .init = setup, .lookup = lookup, .getattr = getattr_gate, .read = read_gate,
        .write = write_gate,
    };
    struct fuse_session *se = fuse_session_new(&args, &ops, sizeof(ops), NULL);
    if (!se || fuse_session_mount(se, argv[1]))
        return 1;
    setbuf(stdout, NULL);
    struct fuse_buf buf = {0};
    struct pollfd fds[] = {{fuse_session_fd(se), POLLIN, 0}, {0, POLLIN, 0}};
    int hold = argc == 3 && !strcmp(argv[2], "hold");
    pthread_t worker;
    int started = 0;
    for (;;) {
        int n = poll(fds, 2, pending ? 8000 : -1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            errx(1, "gate timeout or poll error");
        if (fds[0].revents) {
            if (fuse_session_receive_buf(se, &buf) <= 0)
                break;
            fuse_session_process_buf(se, &buf);
        }
        // An interrupt may come from any signal. Only release the kernel
        // fault here. A successful snapshot authorizes a nonzero result.
        if (!hold && pending && fuse_req_interrupted(pending)) {
            if (fuse_reply_buf(pending, (char[PAGE]){0}, PAGE))
                errx(1, "cannot resolve fault");
            pending = NULL;
            puts("interrupt");
        }
        if (fds[1].revents) {
            char command;
            if (read(0, &command, 1) != 1 || command == 'x')
                break;
            if (pending || current < 0 || (command != 'A' && command != 'B'))
                errx(1, "unexpected gate command");
            // The supervisor waits for ready before resuming the VM.
            if (started)
                pthread_join(worker, NULL);
            result = command;
            started = command == 'A';
            if (started) {
                if (pthread_create(&worker, NULL, invalidate, se))
                    errx(1, "cannot start invalidation");
            } else {
                puts("ready");
            }
        }
    }
    if (pending)
        fuse_reply_err(pending, EIO);
    if (started)
        pthread_join(worker, NULL);
    fuse_session_unmount(se);
    fuse_session_destroy(se);
    fuse_opt_free_args(&args);
    return 0;
}
