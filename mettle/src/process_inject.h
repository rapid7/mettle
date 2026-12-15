#ifndef METTLE_PROCESS_INJECT_H
#define METTLE_PROCESS_INJECT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#if defined(__linux__) && ( \
    (defined(__i386__) && __SIZEOF_POINTER__ == 4) || \
    (defined(__x86_64__) && __SIZEOF_POINTER__ == 8) || \
    (defined(__arm__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) || \
    (defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) || \
    (defined(__mips__) && _MIPS_SIM == _ABIO32) || \
    (defined(__mips__) && _MIPS_SIM == _ABI64 && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__))
#define METTLE_CAN_INJECT 1
#endif

#ifdef METTLE_CAN_INJECT
struct inject_process;

/* Every operation returns 0 on success or -1 with errno set, except open
 * (NULL on error) and the descriptor-returning functions. Addresses and
 * syscall arguments use the native unsigned-long ABI. */
struct inject_process *inject_open(pid_t pid);
int inject_close(struct inject_process *process);
int inject_elf_entry(const void *image, size_t length, unsigned long *entry);
int inject_read(struct inject_process *process, unsigned long address, void *data, size_t length);
int inject_write(struct inject_process *process, unsigned long address, const void *data, size_t length);
int inject_syscall(struct inject_process *process, unsigned long number,
    unsigned long first, unsigned long second, unsigned long third,
    unsigned long fourth, unsigned long fifth, unsigned long sixth,
    unsigned long *result);
int inject_allocate(struct inject_process *process, size_t length, int protection, unsigned long *address);
int inject_protect(struct inject_process *process, unsigned long address, size_t length, int protection);
int inject_unmap(struct inject_process *process, unsigned long address, size_t length);
int inject_pipe(struct inject_process *process, unsigned long scratch, int descriptors[2]);
int inject_open_fd(struct inject_process *process, int descriptor, int flags);
/* scratch must address at least 1024 writable bytes in the tracee. */
int inject_transfer_fd(struct inject_process *process, unsigned long scratch, int descriptor);
int inject_remote_close(struct inject_process *process, int descriptor);

/* Execute position-independent code until its breakpoint, with a private
 * stack and one pointer argument (eax/rdi/r0/x0/a0). The native syscall return
 * registers supply the result. The original registers are always restored. */
int inject_run(struct inject_process *process, unsigned long code, size_t length,
    unsigned long stack, unsigned long argument, unsigned long *result);
#endif
#endif
