/* Flywheel Windows corpus driver: strings, conversions, sorting and math. Never run; it only has to link. */
#include <ctype.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static int drv_compare(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static double drv_numbers(const char *text) {
    char *end = NULL;
    double total = strtod(text, &end);
    total += (double)strtol(end, &end, 10);
    total += (double)strtoull(end, &end, 16);
    total += atof(text) + atoi(text) + (double)_atoi64(text);
    char buffer[64];
    _gcvt_s(buffer, sizeof buffer, total, 12);
    _itoa_s((int)total, buffer, sizeof buffer, 7);
    return total + (double)strlen(buffer);
}

static double drv_math(double x) {
    double r = sin(x) + cos(x) + tan(x) + atan2(x, 1.5) + exp(x) + log(x + 2) + log10(x + 3) + pow(x, 1.7);
    r += sqrt(fabs(x)) + floor(x) + ceil(x) + fmod(x, 0.7) + hypot(x, 2) + cbrt(x) + round(x) + trunc(x);
    r += asin(fmin(fmax(x, -1), 1)) + acos(0.25) + sinh(x / 9) + cosh(x / 9) + tanh(x) + expm1(x) + log1p(x + 1);
    float f = sinf((float)x) + cosf((float)x) + powf((float)x, 2.5f) + sqrtf(fabsf((float)x)) + expf((float)x);
    int exponent;
    r += frexp(x, &exponent) + ldexp(x, 3) + modf(x, &r) + (double)f + remainder(x, 3) + nextafter(x, DBL_MAX);
    return isnan(r) ? 0 : r;
}

static size_t drv_strings(char *buffer, size_t size, const char *a, const char *b) {
    strcpy_s(buffer, size, a);
    strcat_s(buffer, size, b);
    char *context = NULL;
    size_t tokens = 0;
    for (char *token = strtok_s(buffer, " ,", &context); token; token = strtok_s(NULL, " ,", &context)) tokens++;
    tokens += strspn(a, "abc") + strcspn(b, "xyz") + (strstr(a, b) != NULL) + (strrchr(a, 'q') != NULL);
    tokens += (size_t)_stricmp(a, b) + (size_t)strncmp(a, b, 3) + (size_t)memcmp(a, b, 2);
    char *copy = _strdup(a);
    _strupr_s(copy, strlen(copy) + 1);
    for (char *p = copy; *p; ++p) *p = (char)(isalpha((unsigned char)*p) ? tolower((unsigned char)*p) : '_');
    tokens += strlen(copy);
    free(copy);
    memmove(buffer + 1, buffer, 4);
    memset(buffer, 0, 1);
    return tokens;
}

static size_t drv_wide(const wchar_t *text) {
    wchar_t copy[128];
    wcscpy_s(copy, 128, text);
    wcscat_s(copy, 128, L"!");
    size_t n = wcslen(copy) + (size_t)wcscmp(copy, text) + (size_t)iswalpha(copy[0]) + (size_t)towupper(copy[1]);
    char narrow[256];
    size_t converted = 0;
    wcstombs_s(&converted, narrow, sizeof narrow, copy, _TRUNCATE);
    wchar_t back[128];
    mbstowcs_s(&converted, back, 128, narrow, _TRUNCATE);
    return n + converted + (size_t)wcstol(text, NULL, 10);
}

int main(int argc, char **argv) {
    const char *words[] = {"pear", "apple", "fig", "kiwi", argc > 1 ? argv[1] : "plum"};
    qsort(words, 5, sizeof words[0], drv_compare);
    const char *key = "fig";
    const char **found = bsearch(&key, words, 5, sizeof words[0], drv_compare);
    char buffer[256];
    size_t tokens = drv_strings(buffer, sizeof buffer, words[0], words[1]);
    double value = drv_numbers(argc > 2 ? argv[2] : "1.5 7 ff");
    printf("%zu %f %f %zu %d\n", tokens, value, drv_math(value), drv_wide(L"12 wide"), found != NULL);
    srand((unsigned)tokens);
    div_t d = div(rand(), 7);
    ldiv_t l = ldiv(labs(-rand()), 9);
    return d.rem + (int)l.quot + abs(-3) > 1000;
}
