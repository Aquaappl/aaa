#include "KGVirtualCommand.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

enum {
    KGCommandMaxStages = 16,
    KGCommandMaxTokens = 4096,
    KGCommandMaxRedirections = 8,
};

// Refused outright: everything that would need real shell semantics. A refusal
// costs one shell fallback, never silence. Control operators handled below
// ('|', '<', '>') are intentionally absent here.
static int kgCommandRefused(int c) {
    switch (c) {
        case '|': case ';': case '&': case '(': case ')':
        case '{': case '}': case '$': case '`': case '*': case '?': case '[':
        case ']': case '#': case '~': case '!': case '\n': case '\r':
            return 1;
        default:
            return 0;
    }
}
// Escapes never make a control operator safe in this fast path.
static int kgCommandEscapable(int c) { return !kgCommandRefused(c); }

struct KGStage {
    char **tokens;          // strdup per token, NULL-terminated
    size_t count;
    KGVirtualRedirection *redirections;
    int redirectionCount;
};

static void kgStageFree(struct KGStage *stage) {
    if (stage->tokens) {
        for (size_t i = 0; i < stage->count; i++) free(stage->tokens[i]);
        free(stage->tokens);
    }
    if (stage->redirections) {
        for (int i = 0; i < stage->redirectionCount; i++) free((void *)stage->redirections[i].path);
        free(stage->redirections);
    }
    memset(stage, 0, sizeof(*stage));
}
static int kgStageToken(struct KGStage *stage, const char *text, size_t length) {
    if (stage->count + 1 >= KGCommandMaxTokens) { errno = E2BIG; return -1; }
    char **tokens = realloc(stage->tokens, (stage->count + 2) * sizeof(*tokens));
    if (!tokens) return -1;
    stage->tokens = tokens;
    char *copy = malloc(length + 1);
    if (!copy) return -1;
    memcpy(copy, text, length);
    copy[length] = 0;
    stage->tokens[stage->count++] = copy;
    stage->tokens[stage->count] = NULL;
    return 0;
}
static int kgStageRedirect(struct KGStage *stage, int fd, int kind, const char *target,
                           size_t length, int sourceFD) {
    if (stage->redirectionCount >= KGCommandMaxRedirections) { errno = E2BIG; return -1; }
    KGVirtualRedirection *list = realloc(stage->redirections,
        (size_t)(stage->redirectionCount + 1) * sizeof(*list));
    if (!list) return -1;
    stage->redirections = list;
    KGVirtualRedirection entry = {fd, kind, NULL, sourceFD};
    if (kind != KGVirtualRedirectionDup) {
        char *copy = malloc(length + 1);
        if (!copy) return -1;
        memcpy(copy, target, length);
        copy[length] = 0;
        entry.path = copy;
    }
    stage->redirections[stage->redirectionCount++] = entry;
    return 0;
}
static int kgAllDigits(const char *text, size_t length) {
    if (!length) return 0;
    for (size_t i = 0; i < length; i++) if (text[i] < '0' || text[i] > '9') return 0;
    return 1;
}

// Parse one redirection target (already positioned at the operator's end).
// Skips spaces, then reads a single word with '...'/"..." quoting. Stops at a
// control operator or whitespace, or at end of line. No expansion is performed.
static int kgParseTarget(const char *line, size_t length, size_t *index, char *out, size_t *outLength) {
    size_t i = *index;
    while (i < length && (line[i] == ' ' || line[i] == '\t')) i++;
    size_t used = 0;
    int mode = 0; // 0 none, 1 single, 2 double
    int sawAnything = 0;
    while (i < length) {
        char c = line[i];
        if (mode == 1) {
            if (c == '\'') { mode = 0; i++; sawAnything = 1; continue; }
            out[used++] = c; i++; continue;
        }
        if (mode == 2) {
            if (c == '"') { mode = 0; i++; sawAnything = 1; continue; }
            if (c == '\\' && i + 1 < length && (line[i + 1] == '"' || line[i + 1] == '\\')) {
                out[used++] = line[i + 1]; i += 2; sawAnything = 1; continue;
            }
            out[used++] = c; i++; continue;
        }
        if (c == '\'' || c == '"') { mode = c == '\'' ? 1 : 2; i++; sawAnything = 1; continue; }
        if (c == '\\') {
            if (i + 1 >= length || !kgCommandEscapable(line[i + 1])) return EINVAL;
            out[used++] = line[i + 1]; i += 2; sawAnything = 1; continue;
        }
        if (c == ' ' || c == '\t' || c == '|' || c == '<' || c == '>' || c == '&' || c == ';') break;
        if (kgCommandRefused(c)) return EINVAL;
        out[used++] = c; i++; sawAnything = 1;
    }
    if (mode != 0) return EINVAL;           // unterminated quote
    if (!sawAnything) return EINVAL;        // missing target
    *index = i;
    *outLength = used;
    return 0;
}

// Parses one pipeline; when execute is 0 it validates and frees without binding
// descriptors or starting anything (used to pre-validate a whole command list).
static int kgPipelineRun(KGVirtualSession *session, const char *commandLine,
                         int inFd, int outFd, int errFd, int *exitStatus, int execute) {
    if (!session || !commandLine) { errno = EINVAL; return -1; }
    size_t length = strlen(commandLine);
    if (length > 65536) { errno = E2BIG; return -1; }

    struct KGStage stages[KGCommandMaxStages];
    memset(stages, 0, sizeof(stages));
    int stage = 0, failure = 0, saved = 0, mode = 0;
    char *word = malloc(length + 1);
    if (!word) return -1;
    size_t wordLength = 0;
    int inWord = 0;
    for (size_t i = 0; i <= length; i++) {
        char c = i < length ? commandLine[i] : 0;
        if (mode == 1) {
            if (c == 0) { failure = 1; saved = EINVAL; break; }
            if (c == '\'') { mode = 0; continue; }
            word[wordLength++] = c;
            continue;
        }
        if (mode == 2) {
            if (c == 0) { failure = 1; saved = EINVAL; break; }
            if (c == '"') { mode = 0; continue; }
            if (c == '\\' && i + 1 < length && (commandLine[i + 1] == '"' || commandLine[i + 1] == '\\')) {
                word[wordLength++] = commandLine[i + 1]; i++; continue;
            }
            word[wordLength++] = c;
            continue;
        }
        if (c == 0) break;
        if (c == '\'' || c == '"') { mode = c == '\'' ? 1 : 2; inWord = 1; continue; }
        if (c == '\\') {
            if (i + 1 >= length || !kgCommandEscapable(commandLine[i + 1])) { failure = 1; saved = EINVAL; break; }
            word[wordLength++] = commandLine[i + 1]; i++; inWord = 1;
            continue;
        }
        if (c == '|') {
            if (inWord) { if (kgStageToken(&stages[stage], word, wordLength) < 0) { saved = errno; failure = 1; break; } inWord = 0; wordLength = 0; }
            if (!stages[stage].count) { failure = 1; saved = EINVAL; break; }
            if (++stage >= KGCommandMaxStages) { failure = 1; saved = E2BIG; break; }
            continue;
        }
        if (c == ' ' || c == '\t') {
            if (inWord) { if (kgStageToken(&stages[stage], word, wordLength) < 0) { saved = errno; failure = 1; break; } inWord = 0; wordLength = 0; }
            continue;
        }
        if (c == '<' || c == '>') {
            int fd = c == '<' ? 0 : 1;
            if (inWord && kgAllDigits(word, wordLength) && wordLength <= 2) fd = atoi(word);
            else if (inWord) { if (kgStageToken(&stages[stage], word, wordLength) < 0) { saved = errno; failure = 1; break; } }
            inWord = 0; wordLength = 0;
            if (c == '<') {
                if (i + 1 < length && (commandLine[i + 1] == '<' || commandLine[i + 1] == '&')) { failure = 1; saved = EINVAL; break; }
                size_t at = i + 1, used = 0;
                int parseError = kgParseTarget(commandLine, length, &at, word, &used);
                if (parseError) { failure = 1; saved = parseError; break; }
                if (kgStageRedirect(&stages[stage], fd, KGVirtualRedirectionRead, word, used, -1) < 0) { saved = errno; failure = 1; break; }
                i = at - 1;
                continue;
            }
            int kind = KGVirtualRedirectionTruncate;
            if (i + 1 < length && commandLine[i + 1] == '>') { kind = KGVirtualRedirectionAppend; i++; }
            if (i + 1 < length && commandLine[i + 1] == '&') {
                size_t at = i + 2, start = at;
                while (at < length && commandLine[at] >= '0' && commandLine[at] <= '9') at++;
                if (at == start || at - start > 2) { failure = 1; saved = EINVAL; break; }
                int sourceFD = atoi(commandLine + start);
                if (sourceFD > 2) { failure = 1; saved = EINVAL; break; }
                if (kgStageRedirect(&stages[stage], fd, KGVirtualRedirectionDup, NULL, 0, sourceFD) < 0) { saved = errno; failure = 1; break; }
                i = at - 1;
                continue;
            }
            size_t at = i + 1, used = 0;
            int parseError = kgParseTarget(commandLine, length, &at, word, &used);
            if (parseError) { failure = 1; saved = parseError; break; }
            if (kgStageRedirect(&stages[stage], fd, kind, word, used, -1) < 0) { saved = errno; failure = 1; break; }
            i = at - 1;
            continue;
        }
        if (kgCommandRefused(c)) { failure = 1; saved = EINVAL; break; }
        word[wordLength++] = c; inWord = 1;
    }
    if (!failure) {
        if (mode != 0) { failure = 1; saved = EINVAL; }
        else if (inWord && kgStageToken(&stages[stage], word, wordLength) < 0) { saved = errno; failure = 1; }
        else if (!stages[stage].count) { failure = 1; saved = EINVAL; }
        else stage++;
    }
    free(word);
    if (failure) {
        for (int i = 0; i <= stage && i < KGCommandMaxStages; i++) kgStageFree(&stages[i]);
        errno = saved;
        return -1;
    }

    if (!execute) {
        for (int i = 0; i < stage; i++) kgStageFree(&stages[i]);
        return 0;
    }

    int bound = 0; // bit0 stdin, bit1 stdout, bit2 stderr
    if (inFd >= 0 && fcntl(inFd, F_GETFD) < 0) { saved = errno; goto unwind; }
    if (outFd >= 0 && fcntl(outFd, F_GETFD) < 0) { saved = errno; goto unwind; }
    if (errFd >= 0 && fcntl(errFd, F_GETFD) < 0) { saved = errno; goto unwind; }
    if (inFd >= 0) { if (KGVirtualSessionBindFD(session, inFd, 0) < 0) { saved = errno; goto unwind; } bound |= 1; }
    if (outFd >= 0) { if (KGVirtualSessionBindFD(session, outFd, 1) < 0) { saved = errno; goto unwind; } bound |= 2; }
    if (errFd >= 0) { if (KGVirtualSessionBindFD(session, errFd, 2) < 0) { saved = errno; goto unwind; } bound |= 4; }

    char *const *vectors[KGCommandMaxStages];
    const KGVirtualRedirection *redirections[KGCommandMaxStages];
    int counts[KGCommandMaxStages];
    for (int i = 0; i < stage; i++) {
        vectors[i] = stages[i].tokens;
        redirections[i] = stages[i].redirections;
        counts[i] = stages[i].redirectionCount;
    }
    int status = 0;
    int result = KGVirtualSessionRunPipelineRedirections(session, vectors, redirections, counts, stage, &status);
    saved = errno;
    if (bound & 4) KGVirtualSessionClose(session, 2);
    if (bound & 2) KGVirtualSessionClose(session, 1);
    if (bound & 1) KGVirtualSessionClose(session, 0);
    for (int i = 0; i < stage; i++) kgStageFree(&stages[i]);
    if (result < 0) { errno = saved; return -1; }
    if (exitStatus) *exitStatus = status;
    return 0;

unwind:
    if (bound & 4) KGVirtualSessionClose(session, 2);
    if (bound & 2) KGVirtualSessionClose(session, 1);
    if (bound & 1) KGVirtualSessionClose(session, 0);
    for (int i = 0; i < stage; i++) kgStageFree(&stages[i]);
    errno = saved;
    return -1;
}


// ---------------------------------------------------------------------------------
// Command lists: `;`, `&&`, `||` between pipelines.
//
// A refused segment rejects the WHOLE line before anything runs, so a typo or an
// unsupported construct never half-executes and then falls back to a shell that
// would repeat side effects. Each segment keeps its own exit status; `&&`/`||`
// follow POSIX semantics and the line's status is the last executed segment's.
// ---------------------------------------------------------------------------------
enum { KGJoinSequence = 0, KGJoinAnd, KGJoinOr };

static int kgListSplit(const char *line, size_t *starts, size_t *lengths,
                       int *joiners, int capacity, int *count) {
    size_t length = strlen(line);
    int found = 0;
    size_t start = 0;
    int mode = 0;
    int joiner = KGJoinSequence;
    for (size_t i = 0; i <= length; i++) {
        char c = i < length ? line[i] : 0;
        if (mode == 1) { if (c == 0) return EINVAL; if (c == 0x27) mode = 0; continue; }
        if (mode == 2) {
            if (c == 0) return EINVAL;
            if (c == '\\' && i + 1 < length) { i++; continue; }
            if (c == '"') mode = 0;
            continue;
        }
        if (c == 0x27) { mode = 1; continue; }
        if (c == '"') { mode = 2; continue; }
        if (c == '\\') { i++; continue; }
        int nextJoiner = -1;
        size_t separator = 1;
        if (c == ';') nextJoiner = KGJoinSequence;
        else if (c == '&' && i + 1 < length && line[i + 1] == '&') { nextJoiner = KGJoinAnd; separator = 2; }
        else if (c == '|' && i + 1 < length && line[i + 1] == '|') { nextJoiner = KGJoinOr; separator = 2; }
        else if (c == '&' || c == 0) { /* background '&' is left for the pipeline parser to refuse */ }
        if (nextJoiner < 0 && c != 0) continue;
        if (found >= capacity) return E2BIG;
        starts[found] = start;
        lengths[found] = i - start;
        joiners[found] = joiner;
        found++;
        if (c == 0) break;
        joiner = nextJoiner;
        start = i + separator;
        i = start - 1;
    }
    *count = found;
    return 0;
}

int KGVirtualCommandRun(KGVirtualSession *session, const char *commandLine,
                        int inFd, int outFd, int errFd, int *exitStatus) {
    if (!session || !commandLine) { errno = EINVAL; return -1; }
    enum { KGMaxSegments = 16 };
    size_t starts[KGMaxSegments], lengths[KGMaxSegments];
    int joiners[KGMaxSegments], count = 0;
    int splitError = kgListSplit(commandLine, starts, lengths, joiners, KGMaxSegments, &count);
    if (splitError) { errno = splitError; return -1; }
    if (!count) { errno = EINVAL; return -1; }

    // Validate every segment first; nothing runs when any of them is refused.
    for (int i = 0; i < count; i++) {
        char *segment = strndup(commandLine + starts[i], lengths[i]);
        if (!segment) return -1;
        int result = kgPipelineRun(session, segment, inFd, outFd, errFd, NULL, 0);
        int saved = errno;
        free(segment);
        if (result < 0) { errno = saved; return -1; }
    }

    int status = 0, executed = 0;
    for (int i = 0; i < count; i++) {
        if (joiners[i] == KGJoinAnd && executed && status != 0) continue;
        if (joiners[i] == KGJoinOr && executed && status == 0) continue;
        char *segment = strndup(commandLine + starts[i], lengths[i]);
        if (!segment) return -1;
        int result = kgPipelineRun(session, segment, inFd, outFd, errFd, &status, 1);
        int saved = errno;
        free(segment);
        if (result < 0) { errno = saved; return -1; }
        executed = 1;
    }
    if (exitStatus) *exitStatus = status;
    return 0;
}
