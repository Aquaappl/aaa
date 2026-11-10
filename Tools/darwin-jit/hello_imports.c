// Imported-symbol test for the Mach-O loader. Unlike hello_macho.S this links
// libSystem, so _write/__exit arrive as chained binds and must be resolved to
// guest trampolines. It uses only calls whose Darwin ABI matches the syscall
// vector (write/_exit/_getpid).
#include <unistd.h>

int main(void) {
    static const char message[] = "hello dyn\n";
    write(1, message, sizeof(message) - 1);
    _exit(0);
}
