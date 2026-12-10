int __libc_start_main(int (*main)(int, char **, char **), int argc, char **argv, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end) { return main(argc, argv, 0); }
void abort(void) { for (;;) {} }
int puts(const char *s) { return 0; }
