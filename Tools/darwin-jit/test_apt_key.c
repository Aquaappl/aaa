#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(char *const args[], int expected) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (!child) {
        execv("/var/jb/usr/bin/apt-key", args);
        _exit(42);
    }
    int status = 0;
    return waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
           WEXITSTATUS(status) != expected;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'o') {
        // Oracle mode: let the fake gpgv record the shim's selection.
        char *implicit[] = {"apt-key", "verify", "--status-fd", "7", "signature", "default", NULL};
        if (run(implicit, 0)) return 1;
        puts("apt-key oracle ok");
        return 0;
    }
    if (argc > 1 && argv[1][0] == 'i') {
        // The configuration cannot be evaluated (include/clear/variable), so an
        // implicit keyring must not be guessed: exec fails by design.
        char *implicit[] = {"apt-key", "--quiet", "--readonly", "verify", "--status-fd", "7",
                            "signature", "default", NULL};
        if (run(implicit, 42)) return 1;
        puts("apt-key unreadable trust rejected");
        return 0;
    }
    if (argc > 1 && argv[1][0] == 'c') {
        char *custom[] = {"apt-key", "verify", "--status-fd", "7", "signature", "custom", NULL};
        char *explicitKey[] = {"apt-key", "--keyring", "/var/jb/etc/apt/custom.gpg.d/custom.gpg",
                               "verify", "--status-fd", "7", "signature", "custom", NULL};
        if (run(custom, 0)) return 1;
        if (run(explicitKey, 0)) return 2;
        puts("apt-key custom trust respected");
        return 0;
    }
    char *defaults[] = {"apt-key", "--quiet", "--readonly", "verify", "--status-fd", "7",
                        "signature", "default", NULL};
    char *selected[] = {"apt-key", "--keyring", "/var/jb/etc/apt/trusted.gpg.d/selected.gpg",
                        "verify", "--status-fd", "7", "signature", "selected", NULL};
    char *invalid[] = {"apt-key", "--unexpected", "verify", "--status-fd", "7",
                       "signature", "selected", NULL};
    if (run(defaults, 0) || run(selected, 0) || run(invalid, 42)) return 1;
    puts("apt-key trust selection ok");
    return 0;
}
