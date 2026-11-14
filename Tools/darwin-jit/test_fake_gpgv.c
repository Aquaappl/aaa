#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *dump = getenv("KAGURA_FAKE_GPGV_ARGS");
    if (dump && dump[0]) {
        // Oracle mode: record what the shim selected so a test can compare it
        // with the trust configuration reported by the real apt-config.
        FILE *file = fopen(dump, "w");
        if (!file) return 1;
        for (int index = 1; index < argc; index++) fprintf(file, "%s\n", argv[index]);
        fclose(file);
        return 0;
    }
    if (argc < 7 || strcmp(argv[1], "--status-fd") || strcmp(argv[2], "7") ||
        strcmp(argv[argc - 2], "signature")) return 1;
    int selected = 0, other = 0, custom = 0;
    for (int i = 3; i < argc - 2; i += 2) {
        if (i + 1 >= argc - 2 || strcmp(argv[i], "--keyring")) return 2;
        if (!strcmp(argv[i + 1], "/var/jb/etc/apt/trusted.gpg.d/selected.gpg")) selected++;
        else if (!strcmp(argv[i + 1], "/var/jb/etc/apt/trusted.gpg.d/other.gpg")) other++;
        else if (!strcmp(argv[i + 1], "/var/jb/etc/apt/custom.gpg.d/custom.gpg")) custom++;
        else return 3;
    }
    if (!strcmp(argv[argc - 1], "selected")) return selected == 1 && other == 0 ? 0 : 4;
    if (!strcmp(argv[argc - 1], "default")) return selected == 1 && other == 1 ? 0 : 5;
    if (!strcmp(argv[argc - 1], "custom")) return custom == 1 && !selected && !other ? 0 : 7;
    return 6;
}
