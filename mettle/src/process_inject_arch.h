#ifndef METTLE_PROCESS_INJECT_ARCH_H
#define METTLE_PROCESS_INJECT_ARCH_H

#include <elf.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>

#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif

#if defined(__x86_64__)
typedef struct user_regs_struct inject_regs;
#define INJECT_PC(r) ((r).rip)
#define INJECT_SP(r) ((r).rsp)
#define INJECT_MACHINE EM_X86_64
#define INJECT_MMAP SYS_mmap
#elif defined(__i386__)
typedef struct user_regs_struct inject_regs;
#define INJECT_PC(r) ((r).eip)
#define INJECT_SP(r) ((r).esp)
#define INJECT_MACHINE EM_386
#define INJECT_MMAP SYS_mmap2
#elif defined(__aarch64__)
typedef struct user_regs_struct inject_regs;
#define INJECT_PC(r) ((r).pc)
#define INJECT_SP(r) ((r).sp)
#define INJECT_MACHINE EM_AARCH64
#define INJECT_MMAP SYS_mmap
#elif defined(__arm__)
typedef struct user_regs inject_regs;
#define INJECT_PC(r) ((r).uregs[15])
#define INJECT_SP(r) ((r).uregs[13])
#define INJECT_MACHINE EM_ARM
#define INJECT_MMAP SYS_mmap2
#elif defined(__mips__)
/* Linux PTRACE_GETREGS uses 38 64-bit slots, including for o32.
 * https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/mips/include/uapi/asm/ptrace.h */
typedef struct {
    uint64_t regs[32], lo, hi, pc, badvaddr, status, cause;
} __attribute__((aligned(8))) inject_regs;
#define INJECT_PC(r) ((r).pc)
#define INJECT_SP(r) ((r).regs[29])
#define INJECT_MACHINE EM_MIPS
#if _MIPS_SIM == _ABI64
#define INJECT_MMAP SYS_mmap
#else
#define INJECT_MMAP SYS_mmap2
#define INJECT_STACK_ARGUMENTS 1
#endif
#endif

#if __SIZEOF_POINTER__ == 8
typedef Elf64_Ehdr inject_ehdr;
#define INJECT_CLASS ELFCLASS64
#else
typedef Elf32_Ehdr inject_ehdr;
#define INJECT_CLASS ELFCLASS32
#endif
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define INJECT_DATA ELFDATA2MSB
#else
#define INJECT_DATA ELFDATA2LSB
#endif

static int inject_arch_get_regs(pid_t pid, inject_regs *regs)
{
#if defined(__aarch64__)
    struct iovec io = {regs, sizeof(*regs)};
    return ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &io);
#else
    return ptrace(PTRACE_GETREGS, pid, NULL, regs);
#endif
}

static int inject_arch_set_regs(pid_t pid, const inject_regs *regs)
{
#if defined(__aarch64__)
    struct iovec io = {(void *)regs, sizeof(*regs)};
    return ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &io);
#else
    return ptrace(PTRACE_SETREGS, pid, NULL, regs);
#endif
}

static int inject_arch_syscall_number(pid_t pid, int number)
{
#if defined(__aarch64__)
    struct iovec io = {&number, sizeof(number)};
    return ptrace(PTRACE_SETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &io);
#elif defined(__arm__)
    return ptrace(23, pid, NULL, (void *)(long)number); /* PTRACE_SET_SYSCALL */
#else
    return 0;
#endif
}

static int inject_arch_save_syscall(pid_t pid, const inject_regs *regs, int *number)
{
#if defined(__aarch64__)
    struct iovec io = {number, sizeof(*number)};
    return ptrace(PTRACE_GETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &io);
#elif defined(__arm__)
    *number = regs->uregs[7];
#endif
    return 0;
}

static bool inject_arch_find_syscall(const unsigned char *bytes, size_t count,
    size_t *offset, size_t *length)
{
#if defined(__i386__) || defined(__x86_64__)
#if defined(__x86_64__)
    const unsigned char instruction[] = {0x0f, 0x05};
#else
    const unsigned char instruction[] = {0xcd, 0x80};
#endif
    for (size_t index = 0; index + 2 <= count; index++) {
        if (!memcmp(bytes + index, instruction, 2)) {
            *offset = index; *length = 2; return true;
        }
    }
#else
    for (size_t index = 0; index + 4 <= count; index += 4) {
        uint32_t instruction;
        memcpy(&instruction, bytes + index, sizeof(instruction));
#if defined(__aarch64__)
        bool match = instruction == 0xd4000001;
#elif defined(__arm__)
        bool match = instruction == 0xef000000;
#else
        bool match = (instruction & 0xfc00003f) == 0x0000000c;
#endif
        if (match) { *offset = index; *length = 4; return true; }
    }
#if defined(__arm__)
    for (size_t index = 0; index + 2 <= count; index += 2) {
        uint16_t instruction;
        memcpy(&instruction, bytes + index, sizeof(instruction));
        if (instruction == 0xdf00) { *offset = index; *length = 2; return true; }
    }
#endif
#endif
    return false;
}

static void inject_arch_syscall_regs(inject_regs *regs, unsigned long number,
    const unsigned long args[6], size_t length, unsigned long scratch)
{
#if defined(__x86_64__)
    regs->rax = number; regs->orig_rax = -1;
    regs->rdi = args[0]; regs->rsi = args[1]; regs->rdx = args[2];
    regs->r10 = args[3]; regs->r8 = args[4]; regs->r9 = args[5];
#elif defined(__i386__)
    regs->eax = number; regs->orig_eax = -1;
    regs->ebx = args[0]; regs->ecx = args[1]; regs->edx = args[2];
    regs->esi = args[3]; regs->edi = args[4]; regs->ebp = args[5];
#elif defined(__aarch64__)
    regs->regs[8] = number;
    for (size_t index = 0; index < 6; index++) regs->regs[index] = args[index];
#elif defined(__arm__)
    regs->uregs[7] = number;
    for (size_t index = 0; index < 6; index++) regs->uregs[index] = args[index];
    regs->uregs[16] = (regs->uregs[16] & ~0x20UL) | (length == 2 ? 0x20 : 0);
#else
    regs->regs[0] = 0; /* Cancel an interrupted syscall restart. */
    regs->regs[2] = number;
    for (size_t index = 0; index < 4; index++) regs->regs[index + 4] = args[index];
#if _MIPS_SIM == _ABI64
    regs->regs[8] = args[4]; regs->regs[9] = args[5];
#else
    INJECT_SP(*regs) = scratch;
#endif
#endif
}

static bool inject_arch_original_exit(const inject_regs *regs, unsigned long address)
{
#if defined(__arm__)
    /* ARM reports syscall entry/exit in r12. This handles a restarted Thumb SVC.
     * https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/arm/kernel/ptrace.c */
    return regs->uregs[12] == 1;
#else
    return INJECT_PC(*regs) == address;
#endif
}

static int inject_arch_syscall_phase(pid_t pid, const inject_regs *regs,
    unsigned long number, bool entered)
{
#if defined(__arm__)
    if (regs->uregs[12] != (entered ? 1 : 0)) { errno = EIO; return -1; }
    /* A restart at the same Thumb SVC can retain the cancelled number. */
    if (!entered) return inject_arch_syscall_number(pid, number);
#endif
    return 0;
}

static int inject_arch_result(const inject_regs *regs, unsigned long *result)
{
#if defined(__x86_64__)
    unsigned long value = regs->rax;
#elif defined(__i386__)
    unsigned long value = regs->eax;
#elif defined(__aarch64__)
    unsigned long value = regs->regs[0];
#elif defined(__arm__)
    unsigned long value = regs->uregs[0];
#else
    unsigned long value = regs->regs[2];
    if (regs->regs[7]) { errno = value; return -1; }
#endif
#if !defined(__mips__)
    if (value >= (unsigned long)-4095) { errno = -(long)value; return -1; }
#endif
    *result = value;
    return 0;
}

static void inject_arch_entry_regs(inject_regs *regs, unsigned long entry,
    unsigned long stack, unsigned long argument)
{
    INJECT_PC(*regs) = entry;
    INJECT_SP(*regs) = stack;
#if defined(__x86_64__)
    regs->rdi = argument; regs->orig_rax = -1;
#elif defined(__i386__)
    regs->eax = argument; regs->orig_eax = -1;
#elif defined(__aarch64__)
    regs->regs[0] = argument; regs->regs[30] = 0;
#elif defined(__arm__)
    regs->uregs[0] = argument; regs->uregs[14] = 0;
    regs->uregs[16] = (regs->uregs[16] & ~0x20UL) | (entry & 1 ? 0x20 : 0);
    INJECT_PC(*regs) &= ~1UL;
#else
    regs->regs[0] = 0; regs->regs[4] = argument;
    regs->regs[25] = entry; regs->regs[31] = 0;
#endif
}
#endif
