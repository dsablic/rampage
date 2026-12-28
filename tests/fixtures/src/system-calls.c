// Linux system calls as a C library makes them, without one: built for several processors by build-system-calls.sh.
#if defined __x86_64__
#define KERNEL "syscall"
#define NUMBER "rax"
#define PLACES "rdi", "rsi", "rdx", "r10"
#define RESULT "rax"
#define CHANGED "rcx", "r11", "memory"
enum { nr_read = 0, nr_write = 1, nr_fcntl = 72, nr_exit_group = 231 };
#elif defined __i386__
#define KERNEL "int $0x80"
#define NUMBER "eax"
#define PLACES "ebx", "ecx", "edx", "esi"
#define RESULT "eax"
#define CHANGED "memory"
enum { nr_read = 3, nr_write = 4, nr_fcntl = 221, nr_exit_group = 252 };
#elif defined __aarch64__
#define KERNEL "svc 0"
#define NUMBER "x8"
#define PLACES "x0", "x1", "x2", "x3"
#define RESULT "x0"
#define CHANGED "memory", "cc"
enum { nr_read = 63, nr_write = 64, nr_fcntl = 25, nr_exit_group = 94 };
#elif defined __arm__
#define KERNEL "svc 0"
#define NUMBER "r7"
#define PLACES "r0", "r1", "r2", "r3"
#define RESULT "r0"
#define CHANGED "memory"
enum { nr_read = 3, nr_write = 4, nr_fcntl = 221, nr_exit_group = 248 };
#elif defined __mips__
#define KERNEL "syscall"
#define NUMBER "$2"
#define PLACES "$4", "$5", "$6", "$7"
#define RESULT "$2"
#define CHANGED "memory", "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "hi", "lo"
enum { nr_read = 4003, nr_write = 4004, nr_fcntl = 4220, nr_exit_group = 4246 };
#elif defined __riscv
#define KERNEL "ecall"
#define NUMBER "a7"
#define PLACES "a0", "a1", "a2", "a3"
#define RESULT "a0"
#define CHANGED "memory"
enum { nr_read = 63, nr_write = 64, nr_fcntl = 25, nr_exit_group = 94 };
#endif

#define FIRST(first, ...) first
#define SECOND(first, second, ...) second
#define THIRD(first, second, third, ...) third
#define PLACE(which, places) which(places, 0)

#ifdef __mips__
#define FAILED(result) (flag ? -(result) : (result))
#else
#define FAILED(result) (result)
#endif

static inline __attribute__((always_inline)) long call3(long number, long a, long b, long c) {
    register long wanted asm(NUMBER) = number;
    register long first asm(PLACE(FIRST, PLACES)) = a;
    register long second asm(PLACE(SECOND, PLACES)) = b;
    register long third asm(PLACE(THIRD, PLACES)) = c;
    register long result asm(RESULT);
#ifdef __mips__
    register long flag asm("$7");
    asm volatile(KERNEL : "=r"(result), "=r"(flag) : "r"(wanted), "r"(first), "r"(second), "r"(third)
                 : CHANGED);
#else
    asm volatile(KERNEL : "=r"(result) : "r"(wanted), "r"(first), "r"(second), "r"(third) : CHANGED);
#endif
    return FAILED(result);
}

__attribute__((noinline)) long check(unsigned long result) { return result > -4096ul ? -1 : (long)result; }

// The result comes from the kernel, not from a register that held something else.
__attribute__((noinline)) long put(int file, const char *text, unsigned long length) {
    return check(call3(nr_write, file, (long)text, length));
}

// The kernel writes the local variable.
__attribute__((noinline)) int get(int file) {
    unsigned char byte = 0;
    return call3(nr_read, file, (long)&byte, 1) == 1 ? byte : -1;
}

// Has a third argument for some commands only.
__attribute__((noinline)) long flags(int file) { return check(call3(nr_fcntl, file, 3, 0)); }

// The caller chooses the call.
__attribute__((noinline)) long any(long number, long a, long b, long c) { return check(call3(number, a, b, c)); }

__attribute__((noinline, noreturn)) void quit(int status) {
    call3(nr_exit_group, status, 0, 0);
    __builtin_unreachable();
}

void _start(void) {
    long done = put(1, "ready\n", 6);
    if (flags(0) < 0) quit(2);
    done += any(done, 1, 2, 3);
    quit(get(0) + (int)done);
}
