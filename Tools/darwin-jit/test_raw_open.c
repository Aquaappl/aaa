#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

static long raw_open(const char *path, int flags) {
    register long x0 __asm("x0") = (long)path;
    register long x1 __asm("x1") = flags;
    register long x2 __asm("x2") = 0600;
    register long x16 __asm("x16") = 5;
    __asm volatile("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x16) : "memory", "cc");
    return x0;
}

int main(void) {
    long fd = raw_open("/var/jb/raw-open-input", O_RDONLY);
    if (fd < 0) return 1;
    char c = 0;
    if (read((int)fd, &c, 1) != 1 || c != 'x') return 2;
    close((int)fd);
    if (raw_open("/var/jb/raw-open-output", O_WRONLY | O_CREAT) != -1) return 3;
    puts("raw open write denied ok");
    return 0;
}
