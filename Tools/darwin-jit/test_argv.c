#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *expected[] = {"", "two words", "日本語", "4", "5", "6", "7", "8", "9", "10"};
    if (argc != 11) return 1;
    for (int i = 0; i < 10; i++)
        if (strcmp(argv[i + 1], expected[i])) return 2 + i;
    puts("guest argv ok");
    return 0;
}
