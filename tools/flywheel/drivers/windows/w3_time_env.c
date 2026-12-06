/* Flywheel Windows corpus driver: time, locale, environment, processes and signals. Never run; it only has to
   link. */
#include <locale.h>
#include <process.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <direct.h>
#include <sys/timeb.h>

static jmp_buf drv_jump;
static volatile sig_atomic_t drv_signalled;

static void drv_on_signal(int number) { drv_signalled = number; }

static void drv_on_exit(void) { fputs("bye\n", stderr); }

static int drv_time(void) {
    time_t now = time(NULL);
    struct tm local, utc;
    localtime_s(&local, &now);
    gmtime_s(&utc, &now);
    char text[128];
    strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S %A %B %j", &local);
    char ascii[64];
    asctime_s(ascii, sizeof ascii, &utc);
    time_t back = mktime(&local);
    struct __timeb64 fine;
    _ftime64_s(&fine);
    double elapsed = difftime(back, now) + (double)clock() / CLOCKS_PER_SEC;
    _tzset();
    return (int)strlen(text) + (int)strlen(ascii) + (int)elapsed + fine.millitm;
}

static int drv_locale(void) {
    char *previous = setlocale(LC_ALL, "");
    struct lconv *conventions = localeconv();
    _locale_t c = _create_locale(LC_NUMERIC, "C");
    double value = _strtod_l("3,5", NULL, c);
    char buffer[64];
    _sprintf_l(buffer, "%f", c, value);
    _free_locale(c);
    int collated = strcoll("a", "b");
    char transformed[32];
    strxfrm(transformed, "locale", sizeof transformed);
    return (previous != NULL) + (int)strlen(conventions->decimal_point) + collated + (int)strlen(buffer);
}

static int drv_environment(const char *program) {
    char *value = NULL;
    size_t length = 0;
    _dupenv_s(&value, &length, "PATH");
    free(value);
    _putenv_s("DRV_FLAG", "1");
    char directory[260];
    _getcwd(directory, sizeof directory);
    char full[260];
    _fullpath(full, program, sizeof full);
    char drive[8], dir[260], name[64], ext[16];
    _splitpath_s(full, drive, sizeof drive, dir, sizeof dir, name, sizeof name, ext, sizeof ext);
    return (int)length + (int)strlen(directory) + (int)strlen(name) + _getpid();
}

int main(int argc, char **argv) {
    atexit(drv_on_exit);
    signal(SIGINT, drv_on_signal);
    signal(SIGTERM, drv_on_signal);
    if (setjmp(drv_jump) != 0) return 3;
    int total = drv_time() + drv_locale() + drv_environment(argc > 0 ? argv[0] : "drv");
    if (argc > 3) {
        intptr_t status = _spawnl(_P_WAIT, argv[1], argv[1], argv[2], NULL);
        total += (int)status + system(argv[3]);
        raise(SIGTERM);
        longjmp(drv_jump, 1);
    }
    printf("%d %d\n", total, (int)drv_signalled);
    if (argc > 4) abort();
    if (argc > 5) quick_exit(2);
    return 0;
}
