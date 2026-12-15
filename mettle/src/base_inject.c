#include "base_inject.h"

#ifdef METTLE_CAN_MIGRATE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/mman.h>

#ifndef INJECT_TIMEOUT_SECONDS
#define INJECT_TIMEOUT_SECONDS 30
#endif
#define MIGRATE_PAGE_SIZE 4096
#define MIGRATE_STACK_SIZE (8 * 1024 * 1024 + 2 * MIGRATE_PAGE_SIZE)

static void migrate_close_remote(struct inject_process *process, int *descriptor)
{
    if (*descriptor >= 0) {
        inject_remote_close(process, *descriptor);
        *descriptor = -1;
    }
}

int migrate(pid_t pid, uint32_t arch, const void *stub, size_t stub_len,
    const void *payload, size_t payload_len, int fd, int *release_fd)
{
    struct inject_process *process = NULL;
    unsigned long image = 0, code = 0, stack = 0, entry, child;
    bool have_image = false, have_code = false, have_stack = false;
    int ready[2] = {-1, -1}, release[2] = {-1, -1};
    int ready_read = -1, release_write = -1, transport = -1, rc = 0;
    if (release_fd) *release_fd = -1;
    if (pid <= 0 || pid == getpid() || arch != METTLE_MIGRATE_ARCH ||
        !stub || !stub_len || !payload || !payload_len || !release_fd) {
        errno = EINVAL;
        return 0;
    }
    if (inject_elf_entry(payload, payload_len, &entry) < 0)
        return 0;
    process = inject_open(pid);
    if (!process) return 0;
    if (inject_allocate(process, payload_len, PROT_READ | PROT_WRITE, &image) < 0)
        goto out;
    have_image = true;
    if (entry > ULONG_MAX - image) { errno = EOVERFLOW; goto out; }
    if (inject_allocate(process, stub_len, PROT_READ | PROT_WRITE, &code) < 0)
        goto out;
    have_code = true;
    if (inject_allocate(process, MIGRATE_STACK_SIZE, PROT_READ | PROT_WRITE, &stack) < 0)
        goto out;
    have_stack = true;
    if (inject_protect(process, stack + MIGRATE_PAGE_SIZE, MIGRATE_PAGE_SIZE, PROT_NONE) < 0)
        goto out;
    unsigned long scratch = stack + 256;
    if (inject_pipe(process, scratch, ready) < 0 || inject_pipe(process, scratch, release) < 0)
        goto out;
    ready_read = inject_open_fd(process, ready[0], O_RDONLY);
    release_write = inject_open_fd(process, release[1], O_WRONLY);
    if (ready_read < 0 || release_write < 0) goto out;
    migrate_close_remote(process, &ready[0]);
    migrate_close_remote(process, &release[1]);
    if (fd >= 0 && (transport = inject_transfer_fd(process, scratch, fd)) < 0)
        goto out;
    struct migrate_channel channel = {ready[1], release[0]};
    struct migrate_bootstrap bootstrap = {image, image + entry, transport, stack};
    unsigned long context = stack + 16;
    if (inject_write(process, image, payload, payload_len) < 0 ||
        inject_write(process, code, stub, stub_len) < 0 ||
        inject_write(process, stack, &channel, sizeof(channel)) < 0 ||
        inject_write(process, context, &bootstrap, sizeof(bootstrap)) < 0 ||
        inject_protect(process, image, payload_len, PROT_READ | PROT_WRITE | PROT_EXEC) < 0 ||
        inject_protect(process, code, stub_len, PROT_READ | PROT_EXEC) < 0 ||
        inject_run(process, code, stub_len, (stack + MIGRATE_STACK_SIZE) & ~15UL, context, &child) < 0)
        goto out;
    if (!child || child > INT_MAX) { errno = EIO; goto out; }
    rc = 1;
out:;
    int error = errno;
    /* The child has independent mappings and descriptors after fork. */
    migrate_close_remote(process, &transport);
    migrate_close_remote(process, &ready[0]); migrate_close_remote(process, &ready[1]);
    migrate_close_remote(process, &release[0]); migrate_close_remote(process, &release[1]);
    if (have_stack) inject_unmap(process, stack, MIGRATE_STACK_SIZE);
    if (have_code) inject_unmap(process, code, stub_len);
    if (have_image) inject_unmap(process, image, payload_len);
    if (inject_close(process) < 0) {
        if (rc) error = errno;
        rc = 0;
    }
    if (rc && migrate_wait_ready(ready_read, INJECT_TIMEOUT_SECONDS * 1000) < 0) {
        error = errno;
        rc = 0;
    }
    if (rc) {
        *release_fd = release_write;
        release_write = -1;
    }
    if (ready_read >= 0) close(ready_read);
    if (release_write >= 0) close(release_write);
    errno = error;
    return rc;
}
#endif
