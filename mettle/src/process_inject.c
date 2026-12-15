#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64
#include "process_inject.h"

#ifdef METTLE_CAN_INJECT
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "process_inject_arch.h"

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif
#ifndef INJECT_TIMEOUT_SECONDS
#define INJECT_TIMEOUT_SECONDS 30
#endif

struct inject_process {
    pid_t pid;
    bool attached, stopped, saved, dirty;
    int pending_signal, saved_syscall;
    unsigned long syscall_address;
    size_t syscall_length;
    inject_regs regs;
};

static int process_wait(struct inject_process *t, int *status)
{
	struct timespec start, now, delay = {0, 10000000};
	if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
		return -1;
	for (;;) {
		pid_t rc = waitpid(t->pid, status, __WALL | WNOHANG);
		if (rc == t->pid) {
			if (WIFSTOPPED(*status)) {
				t->stopped = true;
				return 0;
			}
			t->attached = t->stopped = false;
			errno = ESRCH;
			return -1;
		}
		if (rc < 0 && errno != EINTR)
			return -1;
		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
			return -1;
		if (now.tv_sec - start.tv_sec >= INJECT_TIMEOUT_SECONDS) {
			errno = ETIMEDOUT;
			return -1;
		}
		nanosleep(&delay, NULL);
	}
}

static void process_save_signal(struct inject_process *t, int status)
{
	siginfo_t info;
	if (!(status >> 16) && ptrace(PTRACE_GETSIGINFO, t->pid, NULL, &info) == 0 &&
		info.si_code <= 0)
		t->pending_signal = WSTOPSIG(status);
}

static int process_stop(struct inject_process *t)
{
	int status;
	if (t->stopped)
		return 0;
	if (!t->attached) {
		errno = ESRCH;
		return -1;
	}
	if (ptrace(PTRACE_INTERRUPT, t->pid, NULL, NULL) < 0 || process_wait(t, &status) < 0)
		return -1;
	if ((unsigned int)status >> 16 != PTRACE_EVENT_STOP)
		process_save_signal(t, status);
	return 0;
}

static int process_restore(struct inject_process *t)
{
	if (!t->dirty)
		return 0;
	if (process_stop(t) < 0 || inject_arch_set_regs(t->pid, &t->regs) < 0 ||
		inject_arch_syscall_number(t->pid, t->saved_syscall) < 0)
		return -1;
	t->dirty = false;
	return 0;
}

static int process_detach(struct inject_process *t)
{
	if (!t->attached)
		return 0;
	if (process_stop(t) < 0 || process_restore(t) < 0)
		return -1;
	if (ptrace(PTRACE_DETACH, t->pid, NULL, (void *)(long)t->pending_signal) < 0)
		return -1;
	t->attached = t->stopped = false;
	return 0;
}

static int process_elf(const void *data, size_t length, inject_ehdr *header)
{
	if (length < sizeof(*header)) {
		errno = ENOEXEC;
		return -1;
	}
	memcpy(header, data, sizeof(*header));
	if (memcmp(header->e_ident, ELFMAG, SELFMAG) ||
		header->e_ident[EI_CLASS] != INJECT_CLASS ||
		header->e_ident[EI_DATA] != INJECT_DATA || header->e_machine != INJECT_MACHINE) {
		errno = ENOTSUP;
		return -1;
	}
#if defined(__mips__)
	/* n32, MIPS16 and microMIPS need different register/instruction ABIs. */
	if (header->e_flags & (0x20 | 0x02000000 | 0x04000000)) {
		errno = ENOTSUP;
		return -1;
	}
#endif
	return 0;
}

static int process_attach(struct inject_process *t, pid_t pid)
{
	char path[64];
	inject_ehdr header;
	snprintf(path, sizeof(path), "/proc/%ld/exe", (long)pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t length = read(fd, &header, sizeof(header));
	int error = errno;
	close(fd);
	if (length < 0) {
		errno = error;
		return -1;
	}
	if (process_elf(&header, length, &header) < 0)
		return -1;
	memset(t, 0, sizeof(*t));
	t->pid = pid;
	if (ptrace(PTRACE_SEIZE, pid, NULL,
		(void *)PTRACE_O_TRACESYSGOOD) < 0)
		return -1;
	t->attached = true;
	if (process_stop(t) < 0 || inject_arch_get_regs(pid, &t->regs) < 0)
		return -1;
	if (inject_arch_save_syscall(pid, &t->regs, &t->saved_syscall) < 0)
		return -1;
	t->saved = true;
	return 0;
}

static int process_memory(struct inject_process *t, unsigned long address,
	void *data, size_t length, bool write_data)
{
	unsigned char *cursor = data;
	if (!t->stopped || length > ULONG_MAX - address) {
		errno = EINVAL;
		return -1;
	}
	while (length) {
		unsigned long aligned = address & ~(sizeof(long) - 1);
		size_t offset = address - aligned, count = sizeof(long) - offset;
		long word;
		if (count > length)
			count = length;
		if (!write_data || offset || count != sizeof(word)) {
			errno = 0;
			word = ptrace(PTRACE_PEEKDATA, t->pid, (void *)aligned, NULL);
			if (word == -1 && errno)
				return -1;
		}
		if (write_data) {
			memcpy((char *)&word + offset, cursor, count);
			if (ptrace(PTRACE_POKEDATA, t->pid, (void *)aligned, (void *)word) < 0)
				return -1;
		} else {
			memcpy(cursor, (char *)&word + offset, count);
		}
		address += count;
		cursor += count;
		length -= count;
	}
	return 0;
}

static int process_find_syscall(struct inject_process *process)
{
    char path[64], *line = NULL;
    size_t capacity = 0;
    unsigned char bytes[4099];
    int found = 0;
    snprintf(path, sizeof(path), "/proc/%ld/maps", (long)process->pid);
    FILE *maps = fopen(path, "r");
    if (!maps) return -1;
    snprintf(path, sizeof(path), "/proc/%ld/mem", (long)process->pid);
    int memory = open(path, O_RDONLY | O_CLOEXEC);
    if (memory < 0) { int error = errno; fclose(maps); errno = error; return -1; }
    while (!found && getline(&line, &capacity, maps) >= 0) {
        unsigned long start, end;
        char permissions[5];
        if (sscanf(line, "%lx-%lx %4s", &start, &end, permissions) != 3 ||
            permissions[0] != 'r' || permissions[2] != 'x' || end <= start)
            continue;
        for (unsigned long address = start; address < end && !found;) {
            size_t size = end - address < sizeof(bytes) ? end - address : sizeof(bytes);
            ssize_t count = pread(memory, bytes, size, (off_t)address);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            size_t offset, length;
            if (inject_arch_find_syscall(bytes, count, &offset, &length)) {
                process->syscall_address = address + offset;
                process->syscall_length = length;
                found = 1;
            }
            /* Include instructions which cross a read boundary. */
            address += count > 4096 ? 4096 : count;
        }
    }
    free(line);
    close(memory);
    fclose(maps);
    if (!found) errno = ENOENT;
    return found ? 0 : -1;
}

int inject_syscall(struct inject_process *process, unsigned long number,
    unsigned long first, unsigned long second, unsigned long third,
    unsigned long fourth, unsigned long fifth, unsigned long sixth,
    unsigned long *result)
{
    if (!process || !process->attached || !process->stopped || !process->saved || process->dirty || !result) {
        errno = EBUSY;
        return -1;
    }
    inject_regs regs = process->regs, observed;
    unsigned long args[6] = {first, second, third, fourth, fifth, sixth};
    unsigned char saved_stack[32];
    unsigned long scratch = 0;
    int status, rc = -1;
    INJECT_PC(regs) = process->syscall_address;
#ifdef INJECT_STACK_ARGUMENTS
    scratch = ((unsigned long)INJECT_SP(regs) - sizeof(saved_stack)) & ~15UL;
    if (process_memory(process, scratch, saved_stack, sizeof(saved_stack), false) < 0)
        return -1;
    unsigned long stack_args[8] = {0, 0, 0, 0, fifth, sixth, 0, 0};
    if (process_memory(process, scratch, stack_args, sizeof(stack_args), true) < 0)
        return -1;
#endif
    inject_arch_syscall_regs(&regs, number, args, process->syscall_length, scratch);
    process->dirty = true;
    if (inject_arch_set_regs(process->pid, &regs) < 0 ||
        inject_arch_syscall_number(process->pid, -1) < 0)
        goto out;
    bool entered = false;
    for (unsigned int stops = 0; stops < 16; stops++) {
        if (ptrace(PTRACE_SYSCALL, process->pid, NULL, NULL) < 0) goto out;
        process->stopped = false;
        if (process_wait(process, &status) < 0) goto out;
        unsigned int event = (unsigned int)status >> 16;
        if (WSTOPSIG(status) == SIGCHLD && !event) {
            if (!process->pending_signal) process->pending_signal = SIGCHLD;
            continue;
        }
        if (WSTOPSIG(status) != (SIGTRAP | 0x80) || event ||
            inject_arch_get_regs(process->pid, &observed) < 0) {
            process_save_signal(process, status);
            errno = EIO;
            goto out;
        }
        if (!entered && inject_arch_original_exit(&observed, process->syscall_address)) {
            if (inject_arch_set_regs(process->pid, &regs) < 0 ||
                inject_arch_syscall_number(process->pid, -1) < 0)
                goto out;
            continue;
        }
        if (INJECT_PC(observed) != process->syscall_address + process->syscall_length ||
            inject_arch_syscall_phase(process->pid, &observed, number, entered) < 0) {
            errno = EIO;
            goto out;
        }
        if (!entered) { entered = true; continue; }
        rc = inject_arch_result(&observed, result);
        goto out;
    }
    errno = ELOOP;
out:;
    int error = errno;
    if (process_stop(process) < 0) return -1;
    if (scratch && process_memory(process, scratch, saved_stack, sizeof(saved_stack), true) < 0)
        return -1;
    if (process_restore(process) < 0) return -1;
    errno = error;
    return rc;
}

static void process_close_fd(struct inject_process *t, int *fd)
{
	unsigned long ignored;
	if (*fd >= 0) {
		inject_syscall(t, SYS_close, *fd, 0, 0, 0, 0, 0, &ignored);
		*fd = -1;
	}
}

int inject_pipe(struct inject_process *t, unsigned long scratch, int fds[2])
{
	unsigned long ignored;
	if (inject_syscall(t, SYS_pipe2, scratch, O_CLOEXEC, 0, 0, 0, 0, &ignored) < 0)
		return -1;
	return process_memory(t, scratch, fds, sizeof(int) * 2, false);
}

int inject_open_fd(struct inject_process *t, int fd, int flags)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%ld/fd/%d", (long)t->pid, fd);
	return open(path, flags | O_CLOEXEC | O_NONBLOCK);
}

static int process_socket_call(struct inject_process *process, unsigned long scratch,
    unsigned long operation, unsigned long number, unsigned long first,
    unsigned long second, unsigned long third, unsigned long *result)
{
#if defined(__i386__)
    /* socketcall also works before Linux added separate i386 socket syscalls. */
    unsigned long arguments[3] = {first, second, third};
    if (process_memory(process, scratch + 512, arguments, sizeof(arguments), true) < 0)
        return -1;
    return inject_syscall(process, SYS_socketcall, operation, scratch + 512, 0, 0, 0, 0, result);
#else
    return inject_syscall(process, number, first, second, third, 0, 0, 0, result);
#endif
}

/* Transfer the already-connected socket without pidfd_getfd (Linux 5.6).
 * The kernel assigns a unique abstract UNIX address. SO_PEERCRED prevents
 * another local process from receiving the descriptor by racing accept(). */
int inject_transfer_fd(struct inject_process *t, unsigned long scratch, int fd)
{
	int listener = -1, peer = -1, remote = -1, received = -1;
	struct sockaddr_un address = {.sun_family = AF_UNIX};
	socklen_t address_len = sizeof(address);
	unsigned long value;
	listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address.sun_family)) < 0 ||
		getsockname(listener, (struct sockaddr *)&address, &address_len) < 0 || listen(listener, 1) < 0)
		goto out;
	if (process_memory(t, scratch, &address, address_len, true) < 0 ||
		process_socket_call(t, scratch, 1, SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, &value) < 0)
		goto out;
	remote = value;
	if (process_socket_call(t, scratch, 3, SYS_connect, remote, scratch, address_len, &value) < 0)
		goto out;
	for (unsigned int attempt = 0; attempt < 8; attempt++) {
		struct pollfd pollfd = {.fd = listener, .events = POLLIN};
		if (poll(&pollfd, 1, INJECT_TIMEOUT_SECONDS * 1000) <= 0) {
			errno = ETIMEDOUT;
			goto out;
		}
		peer = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
		if (peer < 0)
			goto out;
		struct ucred credentials;
		socklen_t credentials_len = sizeof(credentials);
		if (getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &credentials, &credentials_len) == 0 &&
			credentials.pid == t->pid)
			break;
		close(peer);
		peer = -1;
	}
	if (peer < 0) {
		errno = EACCES;
		goto out;
	}
	char byte = 1;
	union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
	struct iovec io = {&byte, 1};
	struct msghdr message = {.msg_iov = &io, .msg_iovlen = 1,
		.msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
	cmsg->cmsg_level = SOL_SOCKET; cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
	if (sendmsg(peer, &message, MSG_NOSIGNAL) != 1)
		goto out;
	struct {
		struct msghdr message;
		struct iovec io;
		char byte;
		union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
	} remote_message = {0};
	remote_message.message.msg_iov = (void *)(scratch + offsetof(__typeof__(remote_message), io));
	remote_message.message.msg_iovlen = 1;
	remote_message.message.msg_control = (void *)(scratch + offsetof(__typeof__(remote_message), control));
	remote_message.message.msg_controllen = sizeof(remote_message.control.bytes);
	remote_message.io.iov_base = (void *)(scratch + offsetof(__typeof__(remote_message), byte));
	remote_message.io.iov_len = 1;
	if (process_memory(t, scratch, &remote_message, sizeof(remote_message), true) < 0 ||
		process_socket_call(t, scratch, 17, SYS_recvmsg, remote, scratch, 0, &value) < 0 || value != 1 ||
		process_memory(t, scratch, &remote_message, sizeof(remote_message), false) < 0)
		goto out;
	cmsg = &remote_message.control.align;
	if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
		cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
		errno = EPROTO;
		goto out;
	}
	memcpy(&received, CMSG_DATA(cmsg), sizeof(received));
out:;
	int error = errno;
	process_close_fd(t, &remote);
	if (peer >= 0) close(peer);
	if (listener >= 0) close(listener);
	errno = error;
	return received;
}

struct inject_process *inject_open(pid_t pid)
{
    if (pid <= 0 || pid == getpid()) { errno = EINVAL; return NULL; }
    struct inject_process *process = calloc(1, sizeof(*process));
    if (!process) return NULL;
    if (process_attach(process, pid) < 0 || process_find_syscall(process) < 0) {
        int error = errno;
        process_detach(process);
        free(process);
        errno = error;
        return NULL;
    }
    return process;
}

int inject_close(struct inject_process *process)
{
    if (!process) { errno = EINVAL; return -1; }
    int rc = process_detach(process), error = errno;
    free(process);
    errno = error;
    return rc;
}

int inject_elf_entry(const void *image, size_t length, unsigned long *entry)
{
    inject_ehdr header;
    if (!image || !entry) { errno = EINVAL; return -1; }
    if (process_elf(image, length, &header) < 0) return -1;
    if (header.e_type != ET_DYN || header.e_entry >= length) { errno = ENOEXEC; return -1; }
    *entry = header.e_entry;
    return 0;
}

int inject_read(struct inject_process *process, unsigned long address, void *data, size_t length)
{
    return process_memory(process, address, data, length, false);
}

int inject_write(struct inject_process *process, unsigned long address, const void *data, size_t length)
{
    return process_memory(process, address, (void *)data, length, true);
}

int inject_allocate(struct inject_process *process, size_t length, int protection, unsigned long *address)
{
    return inject_syscall(process, INJECT_MMAP, 0, length, protection,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, address);
}

int inject_protect(struct inject_process *process, unsigned long address, size_t length, int protection)
{
    unsigned long ignored;
    return inject_syscall(process, SYS_mprotect, address, length, protection, 0, 0, 0, &ignored);
}

int inject_unmap(struct inject_process *process, unsigned long address, size_t length)
{
    unsigned long ignored;
    return inject_syscall(process, SYS_munmap, address, length, 0, 0, 0, 0, &ignored);
}

int inject_remote_close(struct inject_process *process, int descriptor)
{
    unsigned long ignored;
    return inject_syscall(process, SYS_close, descriptor, 0, 0, 0, 0, 0, &ignored);
}

int inject_run(struct inject_process *process, unsigned long code, size_t length,
    unsigned long stack, unsigned long argument, unsigned long *result)
{
    if (!process || !process->attached || !process->stopped || !process->saved || process->dirty) {
        errno = EBUSY;
        return -1;
    }
    if (!length || length > ULONG_MAX - code || !result) { errno = EINVAL; return -1; }
    inject_regs regs = process->regs;
    inject_arch_entry_regs(&regs, code, stack, argument);
    process->dirty = true;
    int status, rc = -1;
    if (inject_arch_set_regs(process->pid, &regs) < 0 ||
        inject_arch_syscall_number(process->pid, -1) < 0)
        goto out;
    for (unsigned int stops = 0; stops < 16; stops++) {
        if (ptrace(PTRACE_CONT, process->pid, NULL, NULL) < 0) goto out;
        process->stopped = false;
        if (process_wait(process, &status) < 0) goto out;
        unsigned int event = (unsigned int)status >> 16;
        if (WSTOPSIG(status) == SIGCHLD && !event) {
            if (!process->pending_signal) process->pending_signal = SIGCHLD;
            continue;
        }
        if (WSTOPSIG(status) != SIGTRAP || event ||
            inject_arch_get_regs(process->pid, &regs) < 0 ||
            INJECT_PC(regs) < code || INJECT_PC(regs) - code > length) {
            process_save_signal(process, status);
            errno = EIO;
            goto out;
        }
        rc = inject_arch_result(&regs, result);
        goto out;
    }
    errno = ELOOP;
out:;
    int error = errno;
    if (process_restore(process) < 0) return -1;
    errno = error;
    return rc;
}
#endif
