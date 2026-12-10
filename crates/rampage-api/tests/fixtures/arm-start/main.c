int puts(const char *s);
static void __attribute__((noinline)) greet(void) { puts("hello from main"); }
int main(void) { greet(); return 0; }
