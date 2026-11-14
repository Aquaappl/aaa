#include <sys/types.h>
#include <sys/wait.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>

int main(void) {
    struct sigaction action = {0}, previous = {0};
    action.sa_handler = SIG_IGN;
    if (sigaction(SIGINT, &action, &previous)) return 1;
    if (sigaction(SIGINT, &previous, NULL)) return 2;
    for (int kind = 0; kind < 4; kind++) {
        pid_t child = fork();
        if (child < 0) return 10 + kind;
        if (!child) _exit(21 + kind);
        int status = -1;
        pid_t got;
        switch (kind) {
            case 0: got = wait(&status); break;
            case 1: got = wait3(&status, 0, NULL); break;
            case 2: got = waitpid(child, &status, 0); break;
            default: got = wait4(child, &status, 0, NULL); break;
        }
        if (got != child || !WIFEXITED(status) || WEXITSTATUS(status) != 21 + kind)
            return 30 + kind;
    }
    pid_t child = fork();
    if (child < 0) return 40;
    if (!child) {
        *(volatile int *)(uintptr_t)0 = 1;
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFSIGNALED(status) ||
        WTERMSIG(status) != SIGSEGV) return 41;
    errno = 0;
    if (wait3(&status, WNOHANG, NULL) != -1 || errno != ECHILD) return 42;
    int pipefd[2];
    if (pipe(pipefd)) return 43;
    child = fork();
    if (child < 0) return 44;
    if (!child) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(45);
        close(pipefd[1]);
        pid_t grandchild = fork();
        if (grandchild < 0) _exit(46);
        if (!grandchild) {
            if (puts("nested output") == EOF || fflush(stdout) == EOF) _exit(47);
            _exit(0);
        }
        int nestedStatus = 0;
        if (waitpid(grandchild, &nestedStatus, 0) != grandchild ||
            !WIFEXITED(nestedStatus) || WEXITSTATUS(nestedStatus)) _exit(48);
        _exit(0);
    }
    close(pipefd[1]);
    char output[64] = {0};
    ssize_t count = read(pipefd[0], output, sizeof(output) - 1);
    close(pipefd[0]);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) || count != 14 || memcmp(output, "nested output\n", 14))
        return 49;
    if (ferror(stdout)) return 50;
    child = fork();
    if (child < 0) return 51;
    if (!child) {
        static char variable[] = "KG_JIT_RECLAIM_TEST=alive";
        if (putenv(variable)) _exit(52);
        _exit(0);
    }
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status)) return 53;
    (void)getenv("KG_JIT_RECLAIM_TEST");
    puts("wait ABI ok");
    return 0;
}
