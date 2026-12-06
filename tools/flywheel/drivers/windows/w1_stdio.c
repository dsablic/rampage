/* Flywheel Windows corpus driver: stdio, formatting and files. Never run; it only has to link. */
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <wchar.h>

static int drv_log(FILE *out, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int written = vfprintf(out, format, args);
    va_end(args);
    return written;
}

static long drv_copy(const char *from, const char *to) {
    FILE *in = fopen(from, "rb");
    if (!in) return -errno;
    FILE *out = fopen(to, "wb");
    if (!out) {
        fclose(in);
        return -1;
    }
    char buffer[512];
    size_t got;
    long total = 0;
    while ((got = fread(buffer, 1, sizeof buffer, in)) > 0) total += (long)fwrite(buffer, 1, got, out);
    fflush(out);
    fseek(out, 0, SEEK_END);
    total += ftell(out) - total;
    fclose(in);
    fclose(out);
    return total;
}

static int drv_lines(const char *path) {
    FILE *in = fopen(path, "r");
    if (!in) return -1;
    char line[256];
    int count = 0, number = 0;
    while (fgets(line, sizeof line, in)) {
        if (sscanf(line, "%d", &number) == 1) count += number;
        if (strchr(line, '#')) ungetc('#', in), getc(in);
    }
    rewind(in);
    int c;
    while ((c = fgetc(in)) != EOF) count += c == '\n';
    fclose(in);
    return count;
}

static int drv_wide(const wchar_t *name) {
    wchar_t buffer[128];
    swprintf(buffer, 128, L"%ls-%d", name, 42);
    FILE *out = _wfopen(buffer, L"w");
    if (!out) return -1;
    fwprintf(out, L"%ls\n", buffer);
    fputws(L"done\n", out);
    fclose(out);
    return (int)wcslen(buffer);
}

static int drv_low_level(const char *path) {
    int fd = _open(path, _O_RDONLY | _O_BINARY);
    if (fd < 0) return -1;
    struct _stat64 info;
    _fstat64(fd, &info);
    char buffer[64];
    int got = _read(fd, buffer, sizeof buffer);
    _lseeki64(fd, 0, SEEK_SET);
    _close(fd);
    return got + (int)info.st_size;
}

int main(int argc, char **argv) {
    char name[L_tmpnam];
    tmpnam_s(name, sizeof name);
    drv_log(stderr, "%s %d %5.2f %x %p\n", argc > 0 ? argv[0] : "?", argc, 3.25, 255u, (void *)name);
    long copied = argc > 2 ? drv_copy(argv[1], argv[2]) : 0;
    int lines = argc > 1 ? drv_lines(argv[1]) : 0;
    char text[64];
    snprintf(text, sizeof text, "%ld/%d", copied, lines);
    puts(text);
    printf("%d %d\n", drv_wide(L"out"), drv_low_level(argc > 1 ? argv[1] : name));
    setvbuf(stdout, NULL, _IOFBF, 4096);
    perror("drv");
    remove(name);
    return 0;
}
