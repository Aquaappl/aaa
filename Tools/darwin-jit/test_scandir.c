#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int select_entry(const struct dirent *entry) {
    return entry->d_name[0] == 'a';
}

int main(void) {
    struct dirent **entries = NULL;
    int count = scandir("/var/jb/scan-test", &entries, select_entry, NULL);
    if (count != 1 || strcmp(entries[0]->d_name, "alpha")) return 1;
    free(entries[0]);
    free(entries);
    for (int i = 0; i < 300; i++) {
        FILE *file = fopen("/var/jb/scan-test/alpha", "r");
        if (!file || fclose(file)) return 2;
    }
    puts("scandir and FILE reuse ok");
    return 0;
}
