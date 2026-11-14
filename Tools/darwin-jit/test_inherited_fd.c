#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    if (write(9, "before\n", 7) != 7) return 1;
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        if (close(9)) _exit(3);
        errno = 0;
        if (write(9, "wrong\n", 6) != -1 || errno != EBADF) _exit(4);
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 5;
    if (write(9, "after\n", 6) != 6) return 6;
    puts("inherited fd isolation ok");
    return 0;
}
