#define _FILE_OFFSET_BITS 64
#include "base_inject.h"

#ifdef METTLE_CAN_MIGRATE
#include <elf.h>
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
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

/* Older musl headers expose SEIZE/INTERRUPT but omit this Linux event. */
#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

#ifndef INJECT_TIMEOUT_SECONDS
#define INJECT_TIMEOUT_SECONDS 30
#endif
/* The injected main thread keeps using this stack. In particular, decoding
 * and handling another migration request needs substantially more than 64K.
 * Reserve a normal Linux main-thread stack plus a guard and channel page. */
#define INJECT_PAGE_SIZE 4096
#define INJECT_STACK_SIZE (8 * 1024 * 1024 + 2 * INJECT_PAGE_SIZE)

#if defined(__x86_64__)
static const unsigned char syscall_insn[] = {0x0f, 0x05};
#define REG_IP rip
#define REG_SP rsp
#define REG_A rax
#define REG_B rbx
#define REG_C rcx
#define REG_D rdx
#define REG_ORIG_A orig_rax
#define NATIVE_ELF_CLASS ELFCLASS64
#define NATIVE_ELF_MACHINE EM_X86_64
#define MMAP_SYSCALL SYS_mmap
#else
static const unsigned char syscall_insn[] = {0xcd, 0x80};
#define REG_IP eip
#define REG_SP esp
#define REG_A eax
#define REG_B ebx
#define REG_C ecx
#define REG_D edx
#define REG_ORIG_A orig_eax
#define NATIVE_ELF_CLASS ELFCLASS32
#define NATIVE_ELF_MACHINE EM_386
#define MMAP_SYSCALL SYS_mmap2
#endif

struct tracee {
	pid_t pid;
	bool attached, stopped, regs_saved, regs_dirty;
	int pending_signal;
	unsigned long syscall_address;
	struct user_regs_struct saved_regs;
};

static int wait_for_stop(struct tracee *t, int *status)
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
			if (WIFEXITED(*status) || WIFSIGNALED(*status)) {
				t->attached = t->stopped = false;
				errno = ESRCH;
				return -1;
			}
		} else if (rc < 0 && errno != EINTR) {
			if (errno == ECHILD)
				t->attached = t->stopped = false;
			return -1;
		}
		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
			return -1;
		if (now.tv_sec - start.tv_sec >= INJECT_TIMEOUT_SECONDS) {
			errno = ETIMEDOUT;
			return -1;
		}
		nanosleep(&delay, NULL);
	}
}

static void save_pending_signal(struct tracee *t, int status)
{
	/* Preserve external signals, but not faults caused by injected code. */
	siginfo_t info;
	if (!(status >> 16) &&
		ptrace(PTRACE_GETSIGINFO, t->pid, NULL, &info) == 0 &&
		info.si_code <= 0)
		t->pending_signal = WSTOPSIG(status);
}

static int stop_tracee(struct tracee *t)
{
	int status;
	if (t->stopped)
		return 0;
	if (!t->attached) {
		errno = ESRCH;
		return -1;
	}
	if (ptrace(PTRACE_INTERRUPT, t->pid, NULL, NULL) < 0 ||
		wait_for_stop(t, &status) < 0)
		return -1;
	if ((unsigned int)status >> 16 != PTRACE_EVENT_STOP)
		save_pending_signal(t, status);
	return 0;
}

static int restore_registers(struct tracee *t)
{
	if (!t->regs_dirty)
		return 0;
	if (stop_tracee(t) < 0 ||
		ptrace(PTRACE_SETREGS, t->pid, NULL, &t->saved_regs) < 0)
		return -1;
	t->regs_dirty = false;
	return 0;
}

static int detach_tracee(struct tracee *t)
{
	int rc = 0;
	if (!t->attached)
		return 0;
	if (stop_tracee(t) < 0)
		return -1;
	if (restore_registers(t) < 0)
		rc = -1;
	if (ptrace(PTRACE_DETACH, t->pid, NULL,
		(void *)(long)t->pending_signal) < 0)
		return -1;
	t->attached = t->stopped = false;
	return rc;
}

static int target_arch_matches(pid_t pid)
{
	char path[64];
	Elf32_Ehdr header;
	snprintf(path, sizeof(path), "/proc/%ld/exe", (long)pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ssize_t n;
	do {
		n = read(fd, &header, sizeof(header));
	} while (n < 0 && errno == EINTR);
	int saved_errno = errno;
	close(fd);
	if (n != sizeof(header)) {
		errno = n < 0 ? saved_errno : ENOEXEC;
		return 0;
	}
	if (memcmp(header.e_ident, ELFMAG, SELFMAG) ||
		header.e_ident[EI_CLASS] != NATIVE_ELF_CLASS ||
		header.e_ident[EI_DATA] != ELFDATA2LSB ||
		header.e_machine != NATIVE_ELF_MACHINE) {
		errno = ENOTSUP;
		return 0;
	}
	return 1;
}

static int attach_tracee(struct tracee *t, pid_t pid)
{
	memset(t, 0, sizeof(*t));
	t->pid = pid;
	if (ptrace(PTRACE_SEIZE, pid, NULL, NULL) < 0)
		return -1;
	t->attached = true;
	if (stop_tracee(t) < 0 || !target_arch_matches(pid) ||
		ptrace(PTRACE_GETREGS, pid, NULL, &t->saved_regs) < 0)
		return -1;
	t->regs_saved = true;
	return 0;
}

/* Find an existing syscall instruction without changing executable memory. */
static int find_syscall(struct tracee *t)
{
	char path[64], *line = NULL;
	size_t line_len = 0;
	unsigned char buf[4096];
	int found = 0;
	snprintf(path, sizeof(path), "/proc/%ld/maps", (long)t->pid);
	FILE *maps = fopen(path, "r");
	if (!maps)
		return -1;
	snprintf(path, sizeof(path), "/proc/%ld/mem", (long)t->pid);
	int mem = open(path, O_RDONLY | O_CLOEXEC);
	if (mem < 0) {
		int saved_errno = errno;
		fclose(maps);
		errno = saved_errno;
		return -1;
	}
	while (!found && getline(&line, &line_len, maps) >= 0) {
		unsigned long start, end;
		char perms[5];
		if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3 ||
			perms[0] != 'r' || perms[2] != 'x' || end <= start)
			continue;
		bool carry = false;
		for (unsigned long pos = start; pos < end;) {
			size_t len = end - pos < sizeof(buf) ? end - pos : sizeof(buf);
			ssize_t n = pread(mem, buf, len, (off_t)pos);
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				break;
			if (carry && buf[0] == syscall_insn[1]) {
				t->syscall_address = pos - 1;
				found = 1;
				break;
			}
			for (ssize_t i = 0; i + 1 < n; i++) {
				if (buf[i] == syscall_insn[0] && buf[i + 1] == syscall_insn[1]) {
					t->syscall_address = pos + i;
					found = 1;
					break;
				}
			}
			if (found)
				break;
			carry = buf[n - 1] == syscall_insn[0];
			pos += n;
		}
	}
	free(line);
	close(mem);
	fclose(maps);
	if (!found)
		errno = ENOENT;
	return found ? 0 : -1;
}

/* The tracee stays stopped throughout writes, including their error paths. */
static int remote_write(struct tracee *t, unsigned long address,
	const void *data, size_t length)
{
	const unsigned char *src = data;
	if (!t->stopped || length > ULONG_MAX - address) {
		errno = EINVAL;
		return -1;
	}
	while (length) {
		unsigned long aligned = address & ~(sizeof(long) - 1);
		size_t offset = address - aligned;
		size_t chunk = sizeof(long) - offset;
		long word;
		if (chunk > length)
			chunk = length;
		if (offset || chunk != sizeof(word)) {
			errno = 0;
			word = ptrace(PTRACE_PEEKDATA, t->pid, (void *)aligned, NULL);
			if (word == -1 && errno)
				return -1;
		}
		memcpy((unsigned char *)&word + offset, src, chunk);
		if (ptrace(PTRACE_POKEDATA, t->pid, (void *)aligned, (void *)word) < 0)
			return -1;
		address += chunk;
		src += chunk;
		length -= chunk;
	}
	return 0;
}

static int remote_read(struct tracee *t, unsigned long address,
	void *data, size_t length)
{
	unsigned char *dst = data;
	if (!t->stopped || length > ULONG_MAX - address) {
		errno = EINVAL;
		return -1;
	}
	while (length) {
		unsigned long aligned = address & ~(sizeof(long) - 1);
		size_t offset = address - aligned;
		size_t chunk = sizeof(long) - offset;
		if (chunk > length)
			chunk = length;
		errno = 0;
		long word = ptrace(PTRACE_PEEKDATA, t->pid, (void *)aligned, NULL);
		if (word == -1 && errno)
			return -1;
		memcpy(dst, (unsigned char *)&word + offset, chunk);
		address += chunk;
		dst += chunk;
		length -= chunk;
	}
	return 0;
}

static int run_registers(struct tracee *t, struct user_regs_struct *regs,
	int request, unsigned long expected_ip, unsigned long trap_start,
	size_t trap_len)
{
	int status, rc = -1;
	t->regs_dirty = true; /* SETREGS can partially apply a failing request. */
	if (ptrace(PTRACE_SETREGS, t->pid, NULL, regs) < 0 ||
		ptrace(request, t->pid, NULL, NULL) < 0)
		goto out;
	t->stopped = false;
wait_again:
	if (wait_for_stop(t, &status) < 0)
		goto out;
	/* A child from an earlier migration can exit while this target is being
	 * injected again. Defer SIGCHLD until its original registers are restored. */
	if (WSTOPSIG(status) == SIGCHLD && !(status >> 16)) {
		if (!t->pending_signal)
			t->pending_signal = SIGCHLD;
		if (ptrace(PTRACE_GETREGS, t->pid, NULL, regs) < 0)
			goto out;
		if (expected_ip && regs->REG_IP == expected_ip) {
			rc = 0;
			goto out;
		}
		if (ptrace(request, t->pid, NULL, NULL) < 0)
			goto out;
		t->stopped = false;
		goto wait_again;
	}
	if (WSTOPSIG(status) != SIGTRAP || status >> 16) {
		save_pending_signal(t, status);
		errno = EIO;
		goto out;
	}
	if (ptrace(PTRACE_GETREGS, t->pid, NULL, regs) < 0)
		goto out;
	if ((expected_ip && regs->REG_IP != expected_ip) ||
		(trap_len && (regs->REG_IP <= trap_start ||
		regs->REG_IP - trap_start > trap_len))) {
		errno = EIO;
		goto out;
	}
	rc = 0;
out:;
	int saved_errno = errno;
	if (restore_registers(t) < 0)
		return -1;
	errno = saved_errno;
	return rc;
}

static int remote_syscall(struct tracee *t, unsigned long number,
	unsigned long a, unsigned long b, unsigned long c,
	unsigned long d, unsigned long e, unsigned long f, unsigned long *result)
{
	struct user_regs_struct regs = t->saved_regs;
	regs.REG_IP = t->syscall_address;
	regs.REG_A = number;
	regs.REG_ORIG_A = -1; /* Do not restart the interrupted original syscall. */
#if defined(__x86_64__)
	regs.rdi = a; regs.rsi = b; regs.rdx = c;
	regs.r10 = d; regs.r8 = e; regs.r9 = f;
#else
	regs.ebx = a; regs.ecx = b; regs.edx = c;
	regs.esi = d; regs.edi = e; regs.ebp = f;
#endif
	if (run_registers(t, &regs, PTRACE_SINGLESTEP,
		t->syscall_address + sizeof(syscall_insn), 0, 0) < 0)
		return -1;
	if ((unsigned long)regs.REG_A >= (unsigned long)-4095) {
		errno = -(long)regs.REG_A;
		return -1;
	}
	*result = regs.REG_A;
	return 0;
}

static int remote_allocate(struct tracee *t, size_t size, int prot,
	unsigned long *address)
{
	return remote_syscall(t, MMAP_SYSCALL, 0, size, prot,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, address);
}

static int remote_pipe(struct tracee *t, unsigned long scratch, int fds[2])
{
	unsigned long ignored;
	if (remote_syscall(t, SYS_pipe2, scratch, O_CLOEXEC, 0, 0, 0, 0, &ignored) < 0)
		return -1;
	return remote_read(t, scratch, fds, sizeof(int) * 2);
}

static void remote_close(struct tracee *t, int *fd)
{
	unsigned long ignored;
	if (*fd >= 0) {
		remote_syscall(t, SYS_close, *fd, 0, 0, 0, 0, 0, &ignored);
		*fd = -1;
	}
}

static int open_tracee_fd(struct tracee *t, int fd, int flags)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%ld/fd/%d", (long)t->pid, fd);
	return open(path, flags | O_CLOEXEC | O_NONBLOCK);
}

static int read_with_timeout(int fd, void *data, size_t length, int timeout_ms)
{
	struct timespec start, now;
	unsigned char *dst = data;
	if (timeout_ms >= 0 && clock_gettime(CLOCK_MONOTONIC, &start) < 0)
		return -1;
	while (length) {
		int remaining = -1;
		if (timeout_ms >= 0) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
				return -1;
			long elapsed = (now.tv_sec - start.tv_sec) * 1000 +
				(now.tv_nsec - start.tv_nsec) / 1000000;
			if (elapsed >= timeout_ms) {
				errno = ETIMEDOUT;
				return -1;
			}
			remaining = timeout_ms - elapsed;
		}
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		int rc = poll(&pfd, 1, remaining);
		if (rc < 0 && errno == EINTR)
			continue;
		if (rc <= 0) {
			if (!rc)
				errno = ETIMEDOUT;
			return -1;
		}
		ssize_t count = read(fd, dst, length);
		if (count < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (count <= 0) {
			if (!count)
				errno = EPIPE;
			return -1;
		}
		dst += count;
		length -= count;
	}
	return 0;
}

static int write_status(int fd, int32_t status)
{
	ssize_t count;
	do {
		count = write(fd, &status, sizeof(status));
	} while (count < 0 && errno == EINTR);
	if (count != sizeof(status)) {
		if (count >= 0)
			errno = EIO;
		return -1;
	}
	return 0;
}

void migrate_child_failed(const struct migrate_channel *channel, int error)
{
	if (channel) {
		write_status(channel->ready_fd, error > 0 ? error : EIO);
		close(channel->ready_fd);
		close(channel->release_fd);
	}
}

int migrate_child_wait(const struct migrate_channel *channel)
{
	int rc = write_status(channel->ready_fd, 0);
	int saved_errno = errno;
	close(channel->ready_fd);
	if (!rc) {
		unsigned char release;
		/* The source may need to retry its final HTTP response. It owns the
		 * write end, so a release byte commits the handoff and EOF cancels it.
		 * A local deadline could kill a ready child before a queued success
		 * response reaches the controller. */
		rc = read_with_timeout(channel->release_fd, &release, 1, -1);
		if (!rc && release != 1) {
			errno = ECANCELED;
			rc = -1;
		}
		saved_errno = errno;
	}
	close(channel->release_fd);
	errno = saved_errno;
	return rc;
}

int migrate_release(int release_fd)
{
	const unsigned char release = 1;
	ssize_t count;
	do {
		count = write(release_fd, &release, sizeof(release));
	} while (count < 0 && errno == EINTR);
	int saved_errno = count < 0 ? errno : EIO;
	close(release_fd);
	if (count == sizeof(release))
		return 0;
	errno = saved_errno;
	return -1;
}

int migrate(pid_t pid, uint32_t arch, const void *stub, size_t stub_len,
	const void *payload, size_t payload_len, int fd, int *release_fd)
{
	struct tracee t = {0};
	unsigned long payload_address = 0, stub_address = 0, stack_address = 0;
	bool have_payload = false, have_stub = false, have_stack = false;
	int ready[2] = {-1, -1}, release[2] = {-1, -1};
	int ready_read = -1, release_write = -1;
	int rc = 0;
	if (release_fd)
		*release_fd = -1;
	if (pid <= 0 || pid == getpid() || arch != METTLE_MIGRATE_ARCH ||
		!stub || !stub_len || !payload || !payload_len || !release_fd) {
		errno = EINVAL;
		return 0;
	}
	if (attach_tracee(&t, pid) < 0 || find_syscall(&t) < 0)
		goto out;
	if (remote_allocate(&t, payload_len, PROT_READ | PROT_WRITE | PROT_EXEC,
		&payload_address) < 0)
		goto out;
	have_payload = true;
	if (remote_allocate(&t, stub_len, PROT_READ | PROT_WRITE | PROT_EXEC,
		&stub_address) < 0)
		goto out;
	have_stub = true;
	if (remote_allocate(&t, INJECT_STACK_SIZE, PROT_READ | PROT_WRITE,
		&stack_address) < 0)
		goto out;
	have_stack = true;
	unsigned long ignored;
	if (remote_syscall(&t, SYS_mprotect, stack_address + INJECT_PAGE_SIZE,
		INJECT_PAGE_SIZE, PROT_NONE, 0, 0, 0, &ignored) < 0)
		goto out;
	unsigned long scratch = stack_address + sizeof(struct migrate_channel);
	if (remote_pipe(&t, scratch, ready) < 0 ||
		remote_pipe(&t, scratch, release) < 0)
		goto out;
	ready_read = open_tracee_fd(&t, ready[0], O_RDONLY);
	release_write = open_tracee_fd(&t, release[1], O_WRONLY);
	if (ready_read < 0 || release_write < 0)
		goto out;
	remote_close(&t, &ready[0]);
	remote_close(&t, &release[1]);
	struct migrate_channel channel = {ready[1], release[0]};
	if (remote_write(&t, payload_address, payload, payload_len) < 0 ||
		remote_write(&t, stub_address, stub, stub_len) < 0 ||
		remote_write(&t, stack_address, &channel, sizeof(channel)) < 0)
		goto out;

	struct user_regs_struct regs = t.saved_regs;
	regs.REG_IP = stub_address;
	regs.REG_SP = (stack_address + INJECT_STACK_SIZE) & ~15UL;
	regs.REG_A = payload_address;
	regs.REG_B = getpid();
	regs.REG_C = fd;
	regs.REG_D = stack_address;
	regs.REG_ORIG_A = -1;
	if (run_registers(&t, &regs, PTRACE_CONT, 0, stub_address, stub_len) < 0)
		goto out;
	if ((long)regs.REG_A <= 0) {
		errno = regs.REG_A ? -(long)regs.REG_A : EIO;
		goto out;
	}
	rc = 1;
out:;
	int saved_errno = errno;
	if (t.stopped && t.regs_saved && !t.regs_dirty) {
		remote_close(&t, &ready[0]);
		remote_close(&t, &ready[1]);
		remote_close(&t, &release[0]);
		remote_close(&t, &release[1]);
		/* The forked child has its own mappings and descriptor table. */
		unsigned long ignored;
		if (have_stack)
			remote_syscall(&t, SYS_munmap, stack_address, INJECT_STACK_SIZE,
				0, 0, 0, 0, &ignored);
		if (have_stub)
			remote_syscall(&t, SYS_munmap, stub_address, stub_len,
				0, 0, 0, 0, &ignored);
		if (have_payload)
			remote_syscall(&t, SYS_munmap, payload_address, payload_len,
				0, 0, 0, 0, &ignored);
	}
	if (detach_tracee(&t) < 0) {
		if (rc)
			saved_errno = errno;
		rc = 0;
	}
	if (rc) {
		int32_t status;
		if (read_with_timeout(ready_read, &status, sizeof(status),
			INJECT_TIMEOUT_SECONDS * 1000) < 0) {
			saved_errno = errno;
			rc = 0;
		} else if (status) {
			saved_errno = status > 0 ? status : EIO;
			rc = 0;
		} else {
			*release_fd = release_write;
			release_write = -1;
		}
	}
	if (ready_read >= 0)
		close(ready_read);
	if (release_write >= 0)
		close(release_write);
	errno = saved_errno;
	return rc;
}
#endif
