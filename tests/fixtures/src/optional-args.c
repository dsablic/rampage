/* Calls of open, openat, fcntl and ioctl, whose prototypes are variadic for at most one argument, where the registers
 * after it hold other values. See build-optional-args.sh. */
#ifdef STUB
int open(const char *path, int flags, ...) { return 0; }
int open64(const char *path, int flags, ...) { return 0; }
int openat(int directory, const char *path, int flags, ...) { return 0; }
int fcntl(int file, int command, ...) { return 0; }
int ioctl(int file, unsigned long request, ...) { return 0; }
int printf(const char *format, ...) { return 0; }
#else
int open(const char *path, int flags, ...);
int open64(const char *path, int flags, ...);
int openat(int directory, const char *path, int flags, ...);
int fcntl(int file, int command, ...);
int ioctl(int file, unsigned long request, ...);
int printf(const char *format, ...);

#define CREATE 0x40
#ifdef __mips__
#undef CREATE
#define CREATE 0x100
#endif
#define TMPFILE 0x410000

/* Each call leaves values in the registers of two more arguments. No O_CREAT: neither is one. */
int read_only(const char *path, int a, int b) { return open(path, 0, a + 1, b + 2) + 1; }
int read_only_at(int directory, const char *path, int a) { return openat(directory, path, 0, a + 1) + 1; }
/* The value O_CREAT has on MIPS, on the others; theirs on MIPS. */
int other_flag(const char *path, int a, int b) { return open(path, CREATE ^ 0x140, a + 1, b + 2) + 1; }
int creates(const char *path, int a, int b) { return open(path, CREATE | 1, a + 1, b + 2) + 1; }
int creates_64(const char *path, int a, int b) { return open64(path, CREATE | 1, a + 1, b + 2) + 1; }
int temporary(const char *path, int a, int b) { return open(path, TMPFILE | 2, a + 1, b + 2) + 1; }
/* Not known here whether there is a mode; more than one there is not. */
int any_flags(const char *path, int flags, int a) { return open(path, flags, a + 1, a + 2) + 1; }
int control(int file, int command, int a) { return fcntl(file, command, a + 1, a + 2) + 1; }
int device(int file, unsigned long request, int a) { return ioctl(file, request, a + 1, a + 2) + 1; }
/* Any number. */
int prints(const char *format, int a, int b) { return printf(format, a + 1, a + 2, b + 3) + 1; }

void _start(void) {
    read_only("", 1, 2);
    read_only_at(0, "", 1);
    other_flag("", 1, 2);
    creates("", 1, 2);
    creates_64("", 1, 2);
    temporary("", 1, 2);
    any_flags("", 1, 2);
    control(1, 2, 3);
    device(1, 2, 3);
    prints("", 1, 2);
}
#endif
