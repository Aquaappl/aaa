#include "KGExecArguments.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    char *arguments[405] = {(char *)"postinst"};
    for (int i = 1; i < 400; i++) arguments[i] = (char *)"operand with spaces";
    arguments[400] = (char *)"";
    arguments[401] = (char *)"日本語.deb";
    arguments[402] = (char *)"--status-fd=51";
    arguments[403] = NULL;
    char *prefix[] = {(char *)"/bin/sh", (char *)"/var/lib/dpkg/info/example.postinst"};
    char **result = KGExecArgumentsPrepend(prefix, 2, arguments, 1); assert(result);
    assert(KGExecArgumentCount(result) == 404);
    assert(!strcmp(result[0], "/bin/sh") && !strcmp(result[1], prefix[1]));
    assert(!strcmp(result[400], "operand with spaces"));
    assert(!strcmp(result[401], "") && !strcmp(result[402], "日本語.deb"));
    assert(!strcmp(result[403], "--status-fd=51")); free(result);

    result = KGExecArgumentsWithoutOption(arguments, "--status-fd"); assert(result);
    assert(KGExecArgumentCount(result) == 402 && !strcmp(result[401], "日本語.deb")); free(result);
    char *options[] = {(char *)"dpkg", (char *)"--status-fd", (char *)"77",
        (char *)"--status-fd-unknown", (char *)"a.deb", NULL};
    result = KGExecArgumentsWithoutOption(options, "--status-fd"); assert(result);
    assert(KGExecArgumentCount(result) == 3 && !strcmp(result[1], "--status-fd-unknown")); free(result);
    char *invalid[] = {(char *)"dpkg", (char *)"--status-fd", NULL};
    assert(!KGExecArgumentsWithoutOption(invalid, "--status-fd") && errno == EINVAL);
    assert(!KGExecArgumentsPrepend(prefix, 2, invalid, 99) && errno == E2BIG);
    assert(!strcmp(arguments[402], "--status-fd=51")); // Borrowed inputs remain untouched.
    puts("PASS: 400+ arguments, empty/non-ASCII operands, exact options and explicit malformed-vector errors");
    return 0;
}
