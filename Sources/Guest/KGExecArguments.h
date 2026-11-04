#ifndef KGExecArguments_h
#define KGExecArguments_h

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

// Borrowed strings, owned pointer vector. Rewriters must finish spawning/copying
// the arguments before freeing this vector; never free its individual entries.
static inline size_t KGExecArgumentCount(char *const argv[]) {
    size_t count = 0;
    while (argv && argv[count]) count++;
    return count;
}
static inline char **KGExecArgumentsPrepend(char *const prefix[], size_t prefixCount,
                                           char *const argv[], size_t skip) {
    size_t count = KGExecArgumentCount(argv);
    if (skip > count || prefixCount > INT_MAX || count - skip > (size_t)INT_MAX - prefixCount) {
        errno = E2BIG; return NULL;
    }
    char **result = calloc(prefixCount + count - skip + 1, sizeof(*result));
    if (!result) return NULL;
    for (size_t i = 0; i < prefixCount; i++) result[i] = prefix[i];
    for (size_t i = skip; i < count; i++) result[prefixCount + i - skip] = argv[i];
    return result;
}
static inline int KGExecArgumentIsOption(const char *argument, const char *option) {
    size_t length = strlen(option);
    return !strncmp(argument, option, length) && (argument[length] == 0 || argument[length] == '=');
}
// Legacy compatibility only: removing this rewrite requires migrating status FD
// transport first. In the meantime never truncate the remaining archive operands.
static inline char **KGExecArgumentsWithoutOption(char *const argv[], const char *option) {
    size_t count = KGExecArgumentCount(argv);
    char **result = calloc(count + 1, sizeof(*result));
    if (!result) return NULL;
    size_t next = 0;
    for (size_t i = 0; i < count; i++) {
        if (i && KGExecArgumentIsOption(argv[i], option)) {
            if (!strchr(argv[i], '=')) {
                if (i + 1 == count) { free(result); errno = EINVAL; return NULL; }
                i++;
            }
        } else result[next++] = argv[i];
    }
    return result;
}

#endif
