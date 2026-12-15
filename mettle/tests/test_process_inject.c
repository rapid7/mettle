#define INJECT_TIMEOUT_SECONDS 1
#include "../src/process_inject.c"
#include <sys/prctl.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #expr, strerror(errno)); \
    exit(1); } } while (0)

static pid_t target;
static int command_fd, reply_fd;

#if defined(__x86_64__)
#define TEST_RETURN "mov %rdi,%rax\nint3\n"
#define TEST_LOOP "jmp inject_test_loop\n"
#elif defined(__i386__)
#define TEST_RETURN "nop\nint3\n"
#define TEST_LOOP "jmp inject_test_loop\n"
#elif defined(__aarch64__)
#define TEST_RETURN "brk #0\n"
#define TEST_LOOP "b inject_test_loop\n"
#elif defined(__arm__)
#define TEST_RETURN ".arm\nbkpt #0\n"
#define TEST_LOOP "b inject_test_loop\n"
#else
#define TEST_RETURN ".set push\n.set noreorder\nmove $v0,$a0\nmove $a3,$zero\nbreak 0\n.set pop\n"
#define TEST_LOOP ".set push\n.set noreorder\nb inject_test_loop\nnop\n.set pop\n"
#endif
__asm__(".pushsection .text\n.balign 16\n"
    ".global inject_test_start\ninject_test_start:\n" TEST_RETURN
    ".global inject_test_end\ninject_test_end:\n"
    ".global inject_test_loop\ninject_test_loop:\n" TEST_LOOP
    ".global inject_test_loop_end\ninject_test_loop_end:\n.popsection\n");
extern char inject_test_start[], inject_test_end[], inject_test_loop[], inject_test_loop_end[];

#if defined(__arm__)
__asm__(".pushsection .text\n.thumb\n.balign 4\n"
    ".global test_thumb_loop\n.type test_thumb_loop, %function\n.thumb_func\n"
    "test_thumb_loop:\nmovs r7, #29\n"
    ".global test_thumb_svc\ntest_thumb_svc:\nsvc #0\nb test_thumb_loop\n.popsection\n");
extern void test_thumb_loop(void);
extern char test_thumb_svc[];
#endif

static void cleanup(void)
{
    if (target > 0) {
        kill(target, SIGKILL);
        while (waitpid(target, NULL, 0) < 0 && errno == EINTR) {}
    }
}

static void check_registers(struct inject_process *process)
{
    inject_regs observed;
    CHECK(inject_arch_get_regs(process->pid, &observed) == 0);
#if defined(__mips__)
    /* PTRACE_SETREGS cannot write the kernel's badvaddr/status/cause fields.
     * https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/mips/kernel/ptrace.c?h=v4.14 */
    CHECK(!memcmp(&observed, &process->regs, offsetof(inject_regs, badvaddr)));
#else
    CHECK(!memcmp(&observed, &process->regs, sizeof(observed)));
#endif
}

int main(void)
{
    int commands[2], replies[2], sockets[2];
    CHECK(pipe(commands) == 0 && pipe(replies) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    target = fork();
    CHECK(target >= 0);
    if (!target) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        char byte;
        for (;;) if (read(commands[0], &byte, 1) == 1) write(replies[1], &byte, 1);
    }
    atexit(cleanup);
    alarm(30);
    command_fd = commands[1]; reply_fd = replies[0];
    char byte = 'p';
    CHECK(write(command_fd, &byte, 1) == 1 && read(reply_fd, &byte, 1) == 1);
    inject_ehdr header = {0};
    unsigned long entry;
    CHECK(inject_elf_entry(&header, sizeof(header), &entry) < 0 && errno == ENOTSUP);
    memcpy(header.e_ident, ELFMAG, SELFMAG);
    header.e_ident[EI_CLASS] = INJECT_CLASS;
    header.e_ident[EI_DATA] = INJECT_DATA;
    header.e_machine = INJECT_MACHINE;
    header.e_type = ET_DYN;
    CHECK(inject_elf_entry(&header, sizeof(header), &entry) == 0 && entry == 0);
    header.e_entry = sizeof(header);
    CHECK(inject_elf_entry(&header, sizeof(header), &entry) < 0 && errno == ENOEXEC);
    CHECK(!inject_open(getpid()) && errno == EINVAL);
    struct inject_process *process = inject_open(target);
    CHECK(process != NULL);
    unsigned long value, memory;
    CHECK(inject_syscall(process, SYS_getpid, 0, 0, 0, 0, 0, 0, &value) == 0);
    CHECK(value == (unsigned long)target);
    CHECK(inject_syscall(process, 0x7fff, 0, 0, 0, 0, 0, 0, &value) < 0 && errno == ENOSYS);
    check_registers(process);
    CHECK(inject_allocate(process, 8192, PROT_READ | PROT_WRITE, &memory) == 0);
    char message[] = "process transfer", received[sizeof(message)];
    CHECK(inject_write(process, memory + 1, message, sizeof(message)) == 0);
    CHECK(inject_read(process, memory + 1, received, sizeof(received)) == 0);
    CHECK(!memcmp(message, received, sizeof(message)));
    CHECK(inject_write(process, 1, "x", 1) < 0);
    check_registers(process);
    int descriptor = inject_transfer_fd(process, memory + 128, sockets[1]);
    CHECK(descriptor >= 0);
    CHECK(inject_syscall(process, SYS_write, descriptor, memory + 1, sizeof(message), 0, 0, 0, &value) == 0);
    CHECK(value == sizeof(message));
    CHECK(read(sockets[0], received, sizeof(received)) == sizeof(received));
    CHECK(!memcmp(message, received, sizeof(message)));
    CHECK(inject_remote_close(process, descriptor) == 0);
    size_t code_length = inject_test_end - inject_test_start;
    CHECK(inject_write(process, memory, inject_test_start, code_length) == 0);
    CHECK(inject_protect(process, memory, 4096, PROT_READ | PROT_EXEC) == 0);
    CHECK(inject_run(process, memory, code_length, memory + 8192, 0x12345678, &value) == 0);
    CHECK(value == 0x12345678);
    check_registers(process);
    CHECK(inject_protect(process, memory, 4096, PROT_READ | PROT_WRITE) == 0);
    code_length = inject_test_loop_end - inject_test_loop;
    CHECK(inject_write(process, memory, inject_test_loop, code_length) == 0);
    CHECK(inject_protect(process, memory, 4096, PROT_READ | PROT_EXEC) == 0);
    CHECK(inject_run(process, memory, code_length, memory + 8192, 0, &value) < 0 && errno == ETIMEDOUT);
    check_registers(process);
    CHECK(inject_unmap(process, memory, 8192) == 0);
    CHECK(inject_close(process) == 0);
    CHECK(write(command_fd, &byte, 1) == 1 && read(reply_fd, &byte, 1) == 1);
#if defined(__arm__)
    cleanup();
    target = fork();
    CHECK(target >= 0);
    if (!target) test_thumb_loop();
    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/syscall", (long)target);
    long number = -1;
    for (unsigned int attempt = 0; attempt < 100 && number != SYS_pause; attempt++) {
        FILE *status = fopen(path, "r");
        if (status) {
            if (fscanf(status, "%ld", &number) != 1) number = -1;
            fclose(status);
        }
        if (number != SYS_pause) usleep(10000);
    }
    CHECK(number == SYS_pause);
    process = inject_open(target);
    CHECK(process != NULL);
    process->syscall_address = (unsigned long)test_thumb_svc & ~1UL;
    process->syscall_length = 2;
    CHECK(inject_syscall(process, SYS_getpid, 0, 0, 0, 0, 0, 0, &value) == 0);
    CHECK(value == (unsigned long)target);
    CHECK(inject_close(process) == 0);
#endif
    puts("Process injection, descriptor transfer, execution and restoration passed");
    return 0;
}
