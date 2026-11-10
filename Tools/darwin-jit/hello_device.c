// Device-side smoke test for the JIT runtime: exercises the guest heap, string
// functions, stack varargs and stdio, then writes the result to a file the host
// can copy back (the helper's stdout is not captured).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static FILE *kg_open_result(void) {
    const char *home = getenv("HOME");
    char path[512];
    if (home && home[0]) {
        snprintf(path, sizeof(path), "%s/Documents/kagura-guest-libc.txt", home);
        FILE *file = fopen(path, "w");
        if (file) return file;
    }
    const char *tmp = getenv("TMPDIR");
    if (tmp && tmp[0]) {
        snprintf(path, sizeof(path), "%s/kagura-guest-libc.txt", tmp);
        FILE *file = fopen(path, "w");
        if (file) return file;
    }
    return NULL;
}

int main(void) {
    FILE *out = kg_open_result();
    if (!out) return 3;

    char *buffer = malloc(64);
    if (!buffer) { fclose(out); return 2; }
    strcpy(buffer, "libc");
    size_t length = strlen(buffer);
    snprintf(buffer + length, 64 - length, " %d %s\n", 42, "works");
    fputs(buffer, out);
    free(buffer);

    fputs("second line\n", out);
    fclose(out);
    return 0;
}
