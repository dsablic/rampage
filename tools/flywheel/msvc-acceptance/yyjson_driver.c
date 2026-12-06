/* SPDX-License-Identifier: Apache-2.0
 * MSVC acceptance, source C (docs/plans/2026-12-06-windows-corpus.md, slice 6): a small owned driver for yyjson
 * that reads a JSON file (or a built-in document), walks it, sorts its keys and writes it back. It is only compiled
 * and linked, never run, by the acceptance workflow. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yyjson.h"

static int compare_keys(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static double sum_numbers(yyjson_val *value) {
    double total = 0;
    size_t index, count;
    yyjson_val *key, *item;
    if (yyjson_is_num(value)) {
        return yyjson_get_num(value);
    }
    if (yyjson_is_arr(value)) {
        yyjson_arr_foreach(value, index, count, item) { total += sum_numbers(item); }
    } else if (yyjson_is_obj(value)) {
        yyjson_obj_foreach(value, index, count, key, item) { total += sum_numbers(item); }
    }
    return total;
}

int main(int argc, char **argv) {
    static const char builtin[] = "{\"name\":\"rampage\",\"sizes\":[1,2,3.5],\"nested\":{\"b\":4,\"a\":-1}}";
    yyjson_read_err error;
    yyjson_doc *doc = argc > 1 ? yyjson_read_file(argv[1], 0, NULL, &error)
                               : yyjson_read_opts((char *)builtin, strlen(builtin), 0, NULL, &error);
    yyjson_val *root, *key, *item;
    const char **keys;
    size_t index, count, used = 0;
    yyjson_mut_doc *copy;
    char *text;
    if (!doc) {
        fprintf(stderr, "read error %u at %zu: %s\n", error.code, error.pos, error.msg);
        return 1;
    }
    root = yyjson_doc_get_root(doc);
    printf("sum %.3f\n", sum_numbers(root));
    if (yyjson_is_obj(root)) {
        keys = malloc(sizeof(*keys) * (yyjson_obj_size(root) + 1));
        if (!keys) {
            yyjson_doc_free(doc);
            return 2;
        }
        yyjson_obj_foreach(root, index, count, key, item) { keys[used++] = yyjson_get_str(key); }
        qsort(keys, used, sizeof(*keys), compare_keys);
        for (index = 0; index < used; index++) {
            printf("%s\n", keys[index]);
        }
        free(keys);
    }
    copy = yyjson_doc_mut_copy(doc, NULL);
    yyjson_mut_obj_add_str(copy, yyjson_mut_doc_get_root(copy), "tool", "msvc-acceptance");
    text = yyjson_mut_write(copy, YYJSON_WRITE_PRETTY, NULL);
    if (text) {
        fputs(text, stdout);
        free(text);
    }
    yyjson_mut_doc_free(copy);
    yyjson_doc_free(doc);
    return 0;
}
