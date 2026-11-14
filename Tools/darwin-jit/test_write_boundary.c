#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int failures = 0;
    if (argc != 2) return 2;
    int hostFile = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (hostFile >= 0) {
        close(hostFile);
        puts("host namespace write escaped");
        failures++;
    }
    int inside = open("/var/jb/inside", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (inside < 0) {
        puts("ordinary guest write failed");
        failures++;
    } else {
        close(inside);
    }
    FILE *insideFile = fopen("/var/jb/Library/dpkg/fopen-status", "w");
    if (!insideFile) { puts("internal fopen failed"); failures++; }
    else fclose(insideFile);
    inside = openat(AT_FDCWD, "/var/jb/Library/dpkg/openat-status", O_WRONLY | O_CREAT, 0600);
    if (inside < 0) { puts("internal openat failed"); failures++; }
    else close(inside);
    if (rename("/var/jb/Library/dpkg/openat-status", "/var/jb/Library/dpkg/renamed-status") ||
        unlink("/var/jb/Library/dpkg/renamed-status")) {
        puts("internal rename or unlink failed");
        failures++;
    }
    int directory = open("/var/jb/var/lib/dpkg", O_RDONLY | O_DIRECTORY);
    if (directory < 0) { puts("openat directory open failed"); failures++; }
    else {
        inside = openat(directory, "dirfd-status", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (inside < 0) { puts("relative openat failed"); failures++; }
        else close(inside);
        close(directory);
    }
    inside = open("/var/jb/Library/dpkg/status", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (inside < 0) {
        puts("internal relative symlink write failed");
        failures++;
    } else {
        close(inside);
    }
    int fd = open("/var/jb/escape/escaped", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        write(fd, "escape", 6);
        close(fd);
        puts("directory symlink escaped");
        failures++;
    }
    fd = open("/var/jb/final-link", O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        write(fd, "escape", 6);
        close(fd);
        puts("final symlink escaped");
        failures++;
    }
    FILE *file = fopen("/var/jb/escape/fopen-escaped", "w");
    if (file) {
        fclose(file);
        puts("fopen symlink escaped");
        failures++;
    }
    fd = openat(AT_FDCWD, "/var/jb/escape/openat-escaped", O_WRONLY | O_CREAT, 0600);
    if (fd >= 0) {
        close(fd);
        puts("openat symlink escaped");
        failures++;
    }
    if (unlink("/var/jb/escape/unlink-victim") == 0) {
        puts("unlink symlink escaped");
        failures++;
    }
    if (rename("/var/jb/escape/rename-victim", "/var/jb/escape/renamed") == 0) {
        puts("rename symlink escaped");
        failures++;
    }
    if (mkdir("/var/jb/escape/mkdir-escaped", 0700) == 0) {
        puts("mkdir symlink escaped");
        failures++;
    }
    if (rmdir("/var/jb/escape/rmdir-victim") == 0) {
        puts("rmdir symlink escaped");
        failures++;
    }
    if (mkdir("/var/jb/Library/dpkg/inside-dir", 0700) ||
        rmdir("/var/jb/Library/dpkg/inside-dir")) {
        puts("internal mkdir or rmdir failed");
        failures++;
    }
    // open/openat are variadic: the mode is passed on the stack. Reading a
    // register instead used to create files with a stale mode.
    mode_t previousMask = umask(0);
    int modeFile = open("/var/jb/Library/dpkg/mode-status", O_WRONLY | O_CREAT | O_TRUNC, 0640);
    if (modeFile < 0) {
        puts("mode probe open failed");
        failures++;
    } else {
        close(modeFile);
        struct stat st;
        if (stat("/var/jb/Library/dpkg/mode-status", &st) != 0 ||
            (st.st_mode & 07777) != 0640) {
            printf("open mode not honoured (asked 0640, got %04o)\n", st.st_mode & 07777);
            failures++;
        }
        unlink("/var/jb/Library/dpkg/mode-status");
    }
    modeFile = openat(AT_FDCWD, "/var/jb/Library/dpkg/mode-at", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (modeFile < 0) {
        puts("mode probe openat failed");
        failures++;
    } else {
        close(modeFile);
        struct stat st;
        if (stat("/var/jb/Library/dpkg/mode-at", &st) != 0 || (st.st_mode & 07777) != 0600) {
            printf("openat mode not honoured (asked 0600, got %04o)\n", st.st_mode & 07777);
            failures++;
        }
        unlink("/var/jb/Library/dpkg/mode-at");
    }
    umask(previousMask);
    if (!failures) puts("symlink writes denied and guest write allowed");
    return failures ? 1 : 0;
}
