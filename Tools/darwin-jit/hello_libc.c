// Wider libc test for the Mach-O loader: guest heap, string functions, stdio,
// varargs on the stack, imported data (__stdoutp), errno and argv.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char *buffer = malloc(64);
    if (!buffer) return 2;
    strcpy(buffer, "libc");
    size_t length = strlen(buffer);
    snprintf(buffer + length, 64 - length, " %d %s\n", 42, "works");
    fputs(buffer, stdout);
    free(buffer);

    const char *dir = getenv("TMPDIR");
    if (!dir) dir = ".";
    char path[256];
    snprintf(path, sizeof(path), "%s/kg_libc_test.txt", dir);

    FILE *file = fopen(path, "w");
    if (!file) {
        printf("write open failed errno=%d %s\n", errno, strerror(errno));
        return 1;
    }
    fputs("first\nsecond\n", file);
    fclose(file);

    file = fopen(path, "r");
    if (!file) {
        printf("read open failed errno=%d %s\n", errno, strerror(errno));
        return 1;
    }
    char line[64];
    while (fgets(line, sizeof(line), file)) fputs(line, stdout);
    fclose(file);

    printf("argc=%d argv0=%s\n", argc, argv[0]);
    return 0;
}
