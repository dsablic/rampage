/* Flywheel Windows corpus held-out driver: records, sorting, locale, time and the environment. Only the held-out and
 * final splits link it, so no training layout is its layout. Never run; it only has to link. */
#include <ctype.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

struct entry {
    char key[32];
    long value;
};

static volatile sig_atomic_t rec_stop;

static void rec_on_signal(int number) { rec_stop = number; }

static int rec_compare(const void *left, const void *right) {
    const struct entry *a = left, *b = right;
    int order = _stricmp(a->key, b->key);
    return order ? order : (a->value > b->value) - (a->value < b->value);
}

static size_t rec_parse(char *text, struct entry *entries, size_t capacity) {
    size_t count = 0;
    char *context = NULL;
    for (char *token = strtok_s(text, ";\n", &context); token && count < capacity;
         token = strtok_s(NULL, ";\n", &context)) {
        char *equals = strchr(token, '=');
        if (!equals) continue;
        *equals = '\0';
        while (isspace((unsigned char)*token)) token++;
        strncpy_s(entries[count].key, sizeof entries[count].key, token, _TRUNCATE);
        for (char *c = entries[count].key; *c; c++) *c = (char)tolower((unsigned char)*c);
        entries[count].value = strtol(equals + 1, NULL, 0);
        count++;
    }
    return count;
}

static void rec_report(FILE *out, const struct entry *entries, size_t count) {
    char stamp[64];
    time_t now = time(NULL);
    struct tm local;
    localtime_s(&local, &now);
    strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S %a %b", &local);
    fprintf(out, "# %s (%s)\n", stamp, setlocale(LC_ALL, NULL));
    for (size_t i = 0; i < count; i++) fprintf(out, "%-20s %10ld %#lx\n", entries[i].key, entries[i].value, entries[i].value);
    struct tm utc;
    gmtime_s(&utc, &now);
    fprintf(out, "# utc %d:%02d, %.0f s since start\n", utc.tm_hour, utc.tm_min, difftime(now, mktime(&local)));
}

static int rec_wide(const char *text) {
    wchar_t wide[128];
    size_t converted = 0;
    mbstowcs_s(&converted, wide, 128, text, _TRUNCATE);
    for (wchar_t *c = wide; *c; c++) *c = towupper(*c);
    char back[128];
    wcstombs_s(&converted, back, sizeof back, wide, _TRUNCATE);
    return (int)converted + (int)wcsspn(wide, L"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
}

static void rec_cleanup(void) { fflush(NULL); }

int main(int argc, char **argv) {
    atexit(rec_cleanup);
    signal(SIGINT, rec_on_signal);
    setlocale(LC_ALL, "C");
    char text[512] = "beta=3; alpha=0x10; gamma=-7; Alpha=2";
    if (argc > 1) strcpy_s(text, sizeof text, argv[1]);
    struct entry entries[16];
    size_t count = rec_parse(text, entries, 16);
    qsort(entries, count, sizeof entries[0], rec_compare);
    struct entry wanted = {"beta", 3};
    struct entry *found = bsearch(&wanted, entries, count, sizeof entries[0], rec_compare);
    rec_report(stdout, entries, count);
    char *home = NULL;
    size_t length = 0;
    _dupenv_s(&home, &length, "HOME");
    _putenv_s("REC_COUNT", count ? "some" : "none");
    srand((unsigned)time(NULL));
    char line[96];
    sprintf_s(line, sizeof line, "%s:%zu:%d:%d", home ? home : "-", length, rand() % 100, found != NULL);
    free(home);
    printf("%s %d %s\n", line, rec_wide(line), getenv("REC_COUNT"));
    if (rec_stop) abort();
    return (int)count;
}
