/* Flywheel Windows corpus held-out driver: numbers, conversions, memory and floating-point formatting. Only the
 * held-out and final splits link it. Never run; it only has to link. */
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <malloc.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double num_series(int terms, double x) {
    double sum = 0.0;
    for (int n = 0; n < terms; n++) sum += pow(-1.0, n) * pow(x, 2 * n + 1) / tgamma(2.0 * n + 2.0);
    return sum - sin(x) + cos(x) * exp(-x) + log10(fabs(x) + 1.0) + atan2(x, 2.0) + hypot(x, 3.0);
}

static int num_compare(const void *left, const void *right) {
    double a = *(const double *)left, b = *(const double *)right;
    return (a > b) - (a < b);
}

static void num_format(FILE *out, const double *values, size_t count) {
    for (size_t i = 0; i < count; i++) {
        int exponent = 0;
        double mantissa = frexp(values[i], &exponent);
        fprintf(out, "%12.5e %-10g %a %d %.3f %.0f\n", values[i], values[i], mantissa, exponent, fmod(values[i], 7.0),
                round(ldexp(mantissa, exponent)));
    }
}

static long long num_parse(const char *text) {
    char *end = NULL;
    errno = 0;
    long long whole = strtoll(text, &end, 0);
    if (errno == ERANGE) return LLONG_MAX;
    double fraction = *end == '.' ? strtod(end, &end) : 0.0;
    unsigned long long big = strtoull("18446744073709551615", NULL, 10);
    return whole + (long long)floor(fraction * 1000.0) + (long long)(big % 97);
}

static void *num_buffers(size_t count) {
    double *values = calloc(count, sizeof *values);
    if (!values) return NULL;
    double *grown = realloc(values, 2 * count * sizeof *values);
    if (!grown) {
        free(values);
        return NULL;
    }
    memset(grown + count, 0, count * sizeof *grown);
    memmove(grown + 1, grown, (count - 1) * sizeof *grown);
    void *aligned = _aligned_malloc(256, 64);
    if (aligned) {
        memcpy(aligned, grown, 64);
        _aligned_free(aligned);
    }
    return grown;
}

int main(int argc, char **argv) {
    clock_t started = clock();
    size_t count = argc > 1 ? (size_t)atoi(argv[1]) : 12;
    if (count < 2 || count > 4096) count = 12;
    double *values = num_buffers(count);
    if (!values) return 1;
    for (size_t i = 0; i < count; i++) values[i] = num_series((int)i + 3, (double)i / 3.0 - 1.5);
    qsort(values, count, sizeof *values, num_compare);
    num_format(stdout, values, count);
    ldiv_t parts = ldiv((long)count * 1000003L, 97L);
    lldiv_t wide = lldiv(num_parse(argc > 2 ? argv[2] : "0x7f.25"), 13LL);
    char buffer[64];
    _gcvt_s(buffer, sizeof buffer, values[0] * DBL_EPSILON * 1e15, 10);
    printf("%ld %ld %lld %lld %s %d %.2f\n", parts.quot, parts.rem, wide.quot, wide.rem, buffer, abs(-(int)count),
           (double)(clock() - started) / CLOCKS_PER_SEC + sqrt(fabs(values[count - 1])));
    free(values);
    return 0;
}
