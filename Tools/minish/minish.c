//
//  minish.c
//  KGTools
//
//  In-process POSIX-sh subset interpreter for the ExecBridge. Real child processes are
//  impossible on iOS (fork/vfork/posix_spawn all EPERM for third-party apps, and arm64 PAC
//  kills stack-copy fork emulation), so dpkg maintainer scripts (`sh -c "..."` and
//  `#!/bin/sh` scripts) are executed HERE: every simple command becomes an in-process spawn
//  through the bridge's registered tools (dpkg family, busybox applets, ...), whose exit
//  status is delivered through the bridge's wait emulation.
//
//  Supported: simple commands, `;` `&&` `||` newlines, redirects (> >> < 2> 2>> 2>&1 >&2
//  <> n>), pipes (single stage, via temp files), $VAR ${VAR} $? ${VAR:-def}, $(cmd) and
//  `cmd` capture, quoted strings, if/then/elif/else/fi, for X in ...; do ...; done,
//  while/until, case in a basic form, builtins (echo cd export unset exit shift set
//  trap-noop : true false test [ read-source? no). Unknown externals run as busybox
//  applets. This covers the huge majority of dpkg maintainer scripts.
//

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>

// KAGURA_MINISH_DEBUG (legacy: SBHOST_MINISH_DEBUG) enables the shim trace log.
static int kg_minish_debug(void) {
    return getenv("KAGURA_MINISH_DEBUG") != NULL || getenv("SBHOST_MINISH_DEBUG") != NULL;
}


#include <ctype.h>
#include <dirent.h>
#include <string.h>

#ifndef __unused
#define __unused __attribute__((unused))
#endif

extern char **environ;

__attribute__((visibility("default")))
int minish_main(int argc, char **argv);

// ---------------------------------------------------------------------------
// small dynamic string
// ---------------------------------------------------------------------------
typedef struct { char *p; size_t n, cap; } SB;
static void sbput(SB *s, const char *v, size_t n) {
    if (!n) n = strlen(v);
    if (s->n + n + 1 > s->cap) { s->cap = (s->n + n + 1) * 2; s->p = realloc(s->p, s->cap); }
    memcpy(s->p + s->n, v, n); s->n += n; s->p[s->n] = 0;
}
static void sbput1(SB *s, char c) { sbput(s, &c, 1); }
static void sbputs(SB *s, const char *v) { sbput(s, v, strlen(v)); }

// ---------------------------------------------------------------------------
// variables
// ---------------------------------------------------------------------------
#define MAXVARS 256
static _Thread_local struct { char *name; char *value; int exported; } g_v[MAXVARS];
static _Thread_local int g_nv = 0;
static _Thread_local int g_status = 0;
static _Thread_local int g_exitRequested = 0;
static _Thread_local int g_exitStatus = 0;

static const char *varget(const char *name) {
    for (int i = g_nv - 1; i >= 0; i--) if (!strcmp(g_v[i].name, name)) return g_v[i].value;
    const char *e = getenv(name);
    return e ? e : NULL;
}
static void varset(const char *name, const char *value, int exported) {
    for (int i = 0; i < g_nv; i++) if (!strcmp(g_v[i].name, name)) {
        free(g_v[i].value); g_v[i].value = strdup(value ? value : ""); g_v[i].exported |= exported; return;
    }
    if (g_nv < MAXVARS) { g_v[g_nv].name = strdup(name); g_v[g_nv].value = strdup(value ? value : ""); g_v[g_nv].exported = exported; g_nv++; }
}
static void varunset(const char *name) {
    for (int i = 0; i < g_nv; i++) if (!strcmp(g_v[i].name, name)) {
        free(g_v[i].name); free(g_v[i].value); memmove(&g_v[i], &g_v[i+1], sizeof(g_v[0]) * (g_nv - i - 1)); g_nv--; return;
    }
}

static _Thread_local char g_tmpdir[512] = "";

// debug log to /var/jb/minish.log (append); enabled with KAGURA_MINISH_DEBUG=1
static _Thread_local int dbg_open = -1;
static void mdlog(const char *fmt, ...) {
    if (!kg_minish_debug()) return;
    if (dbg_open < 0) { dbg_open = open("/var/jb/minish.log", O_WRONLY | O_CREAT | O_APPEND, 0644); }
    if (dbg_open < 0) return;
    char buf[1024]; va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    size_t n = strlen(buf);
    if (n < (int)sizeof(buf) - 2) { buf[n] = '\n'; buf[n + 1] = 0; n++; }
    write(dbg_open, buf, n);
}

// forward
static int runlist(const char *src, int fdin, int fdout);
static int runProgram2(const char *src);

// run a command word-list with the current env; returns exit status
static int spawn_bridge(const char *path, char **argv, const char *inPath, int fdout, int fderr) {
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    // stdin: use addopen (the child opens the path itself). A dup2'd fd owned by the parent
    // is not reliably readable by an in-process guest; opening the same path inside the
    // guest's runner thread is (proven: cat by argument reads fine, cat < dup'd fd does not).
    if (inPath && inPath[0]) posix_spawn_file_actions_addopen(&fa, 0, inPath, O_RDONLY, 0);
    if (fdout !=  1) posix_spawn_file_actions_adddup2(&fa, fdout, 1);
    if (fderr !=  2) posix_spawn_file_actions_adddup2(&fa, fderr, 2);
    char **envp = environ;
    pid_t pid = -1;
    int r = posix_spawn(&pid, path, &fa, NULL, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    if (r != 0) return 254;     // spawn itself failed (unregistered -> real spawn -> EPERM)
    int st = 0;
    pid_t waited;
    do { waited = waitpid(pid, &st, 0); } while (waited < 0 && errno == EINTR);
    if (waited < 0) return 1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 1;
}

// try executing `cmd` with argv: first as a bridge-registered path, then as a busybox
// applet. argv[0] must be the command name; argv is NULL-terminated.
// inPath: when set, stdin comes from opening this path inside the guest.
static int exec_any(const char *cmd, char **argv, const char *inPath, int fdout, int fderr) {
    mdlog("exec_any: cmd=%s inPath=%p[%.24s] fdout=%d", cmd, (void*)inPath, inPath ?: "", fdout);
    // absolute / contains slash: run directly (bridge resolves registered paths in-process)
    if (strchr(cmd, '/')) { int r = spawn_bridge(cmd, argv, inPath, fdout, fderr); mdlog("exec direct %s rc=%d", cmd, r); return r; }

    // PATH search inside our world. Candidates that stat (the bundle's Procursus fallback
    // materialises almost every name) may still be unregistered, so a failed spawn falls
    // through to the next candidate and finally the busybox applet.
    static const char *dirs[] = { "/bin", "/usr/bin", "/var/jb/bin", "/var/jb/usr/bin", NULL };
    char cand[1024];
    int rc = 254;
    for (int i = 0; dirs[i]; i++) {
        snprintf(cand, sizeof(cand), "%s/%s", dirs[i], cmd);
        // Bridge builtins need not exist on the filesystem. In particular setup
        // must be able to run mkdir/chmod before /var/jb has been installed.
        rc = spawn_bridge(cand, argv, inPath, fdout, fderr);
        mdlog("exec PATH %s rc=%d", cand, rc);
        if (rc != 254) return rc;
    }
    // fallback: busybox applet (in-process; covers ~200 commands)
    int n = 0; while (argv[n]) n++;
    char **bb = (char **)calloc((size_t)n + 2, sizeof(char *));
    bb[0] = (char *)"busybox"; bb[1] = (char *)cmd;
    for (int i = 1; i < n; i++) bb[i + 1] = argv[i];
    rc = spawn_bridge("/var/jb/bin/busybox", bb, inPath, fdout, fderr);
    mdlog("exec busybox applet %s rc=%d", cmd, rc);
    free(bb);
    if (rc == 254) rc = 127;
    return rc;
}

// ---------------------------------------------------------------------------
// temp files for pipes / captures
// ---------------------------------------------------------------------------
static _Atomic unsigned int tmpseq = 0;
static char *tmpfile_new(void) {
    char *p = (char *)malloc(600);
    // prefer the guest TMPDIR (always writable), then the bootstrap tmp dir
    const char *t = getenv("TMPDIR");
    if (t && !t[0]) t = NULL;
    snprintf(p, 600, "%s/.minish%u", t ? t : (g_tmpdir[0] ? g_tmpdir : "/var/jb/tmp"),
             atomic_fetch_add(&tmpseq, 1) + 1);
    mdlog("tmpfile: %s", p);
    return p;
}

// ---------------------------------------------------------------------------
// tokenizer
// ---------------------------------------------------------------------------
enum { T_EOF, T_WORD, T_OP, T_NEWLINE };
typedef struct {
    char *src; size_t pos;
    int tok;          // current token
    char word[8192];  // expanded word (for T_WORD)
    char raw[8192];   // same word with quotes removed but $/` kept literal (for bodies captured
                      // by if/for/while: expansions must happen at execution time)
    char op[4];
    int line;
} Tok;

static void terr(Tok *t, const char *msg) {
    fprintf(stderr, "minish: line %d: %s\n", t->line, msg);
}

// expand $ / ` in a raw chunk; handles $VAR ${VAR} $? ${VAR:-d} $(cmd) `cmd` $((arith-no))
static void expandInto(SB *out, const char *s, size_t len, int allow_cmdsub) {
    size_t i = 0;
    while (i < len) {
        char c = s[i];
        if (c == '$' && i + 1 < len) {
            char n = s[i + 1];
            if (n >= '1' && n <= '9') {
                char name[] = {n, 0};
                const char *value = varget(name);
                if (value) sbputs(out, value);
                i += 2; continue;
            }
            if (n == '?') { char b[32]; snprintf(b, sizeof(b), "%d", g_status); sbputs(out, b); i += 2; continue; }
            if (n == '$' || n == '0' || n == '#') {
                char b[32];
                if (n == '$') snprintf(b, sizeof(b), "%d", (int)getpid());
                else if (n == '0') { const char *z = varget("0"); snprintf(b, sizeof(b), "%s", z ? z : "sh"); }
                else snprintf(b, sizeof(b), "%d", 0);
                sbputs(out, b); i += 2; continue;
            }
            if (n == '{') {
                size_t j = i + 2, k = j;
                while (k < len && s[k] != '}') k++;
                if (k < len) {
                    char name[128]; size_t nl = k - j; if (nl > 127) nl = 127;
                    memcpy(name, s + j, nl); name[nl] = 0;
                    char *colon = strchr(name, ':');
                    char *dash = strchr(name, '-');
                    if (colon && colon[1] == '-') {
                        *colon = 0;
                        const char *v = varget(name);
                        if (v && v[0]) sbputs(out, v); else sbputs(out, colon + 2);
                    } else if (dash) {
                        *dash = 0;
                        const char *v = varget(name);
                        sbputs(out, v ? v : dash + 1);
                    } else if (strchr(name, '%') || strchr(name, '#')) {
                        // ${var%...} / ${var#...} suffix/prefix strip (single glob char)
                        char *pct = strchr(name, '%'), *hsh = strchr(name, '#');
                        char sep = pct ? '%' : '#';
                        char *pat = pct ? pct : hsh;
                        *pat = 0;
                        const char *v = varget(name);
                        if (v) {
                            const char *pattern = pat + 1;
                            size_t vl = strlen(v), pl = strlen(pattern);
                            if (sep == '%') {
                                if (pl && strncmp(v + vl - pl, pattern, pl) == 0) sbput(out, v, vl - pl);
                                else sbputs(out, v);
                            } else {
                                if (pl && strncmp(v, pattern, pl) == 0) sbputs(out, v + pl);
                                else sbputs(out, v);
                            }
                        }
                    } else if (strchr(name, ':')) {
                        // ${#var} length
                        if (name[0] == '#') { const char *v = varget(name + 1); char b[16]; snprintf(b, 16, "%zu", v ? strlen(v) : 0); sbputs(out, b); }
                        else { const char *v = varget(name); sbputs(out, v ? v : ""); }
                    } else {
                        const char *v = varget(name);
                        sbputs(out, v ? v : "");
                    }
                    i = k + 1; continue;
                }
            }
            if (n == '(') {
                // $(cmd) — only when allowed (command substitution)
                if (allow_cmdsub) {
                    size_t j = i + 2, depth = 1, k = j;
                    while (k < len && depth) { if (s[k] == '(') depth++; else if (s[k] == ')') depth--; k++; }
                    if (depth == 0) {
                        SB inner; memset(&inner, 0, sizeof(inner));
                        sbput(&inner, s + j, k - 1 - j);
                        // run, capture stdout
                        char *tf = tmpfile_new();
                        SB cmd2; memset(&cmd2, 0, sizeof(cmd2));
                        sbputs(&cmd2, inner.p ? inner.p : "");
                        // run with stdout to tf (the capture relies on fd 1 being dup2'd
                        // to the temp file, so fdout=1 for the nested runlist)
                        {
                            int fd = open(tf, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                            int saved = dup(1);
                            if (fd >= 0) { dup2(fd, 1); close(fd); }
                            mdlog("cmdsub: inner=%s fd=%d", cmd2.p ?: "-", fd);
                            runlist(cmd2.p, 0, 1);
                            fflush(stdout);
                            if (saved >= 0) dup2(saved, 1);
                            close(saved);
                            mdlog("cmdsub: captured=%s", tf);
                        }
                        FILE *fp = fopen(tf, "r");
                        if (fp) {
                            char buf[4096]; size_t r;
                            while ((r = fread(buf, 1, sizeof(buf), fp)) > 0) sbput(out, buf, r);
                            fclose(fp);
                        }
                        unlink(tf); free(tf);
                        free(inner.p); free(cmd2.p);
                        i = k; continue;
                    }
                }
            }
            if (isalpha((unsigned char)n) || n == '_') {
                size_t j = i + 1, k = j;
                while (k < len && (isalnum((unsigned char)s[k]) || s[k] == '_')) k++;
                char name[128]; size_t nl = k - j; if (nl > 127) nl = 127;
                memcpy(name, s + j, nl); name[nl] = 0;
                const char *v = varget(name);
                if (v) sbputs(out, v);
                i = k; continue;
            }
        }
        if (c == '`' && allow_cmdsub) {
            size_t k = i + 1;
            while (k < len && s[k] != '`') k++;
            if (k < len && k > i + 1) {
                SB inner; memset(&inner, 0, sizeof(inner));
                sbput(&inner, s + i + 1, k - i - 1);
                char *tf = tmpfile_new();
                {
                    int fd = open(tf, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                    int saved = dup(1);
                    if (fd >= 0) { dup2(fd, 1); close(fd); }
                    runlist(inner.p ? inner.p : "", 0, 1);
                    fflush(stdout);
                    if (saved >= 0) dup2(saved, 1);
                    close(saved);
                }
                FILE *fp = fopen(tf, "r");
                if (fp) { char buf[4096]; size_t r; while ((r = fread(buf, 1, sizeof(buf), fp)) > 0) sbput(out, buf, r); fclose(fp); }
                unlink(tf); free(tf);
                free(inner.p);
                i = k + 1; continue;
            }
        }
        sbput1(out, c); i++;
    }
}

// split the current word token, handling quotes and $, storing into t->word (expanded)
// and t->raw (quotes removed, $/` kept literal — used when capturing loop/branch bodies)
static int readword(Tok *t) {
    SB w; memset(&w, 0, sizeof(w));
    SB rw; memset(&rw, 0, sizeof(rw));
    size_t i = t->pos; const char *s = t->src;
    int had = 0;
    while (s[i]) {
        char c = s[i];
        if (c == '#' && !had) {
            while (s[i] && s[i] != '\n') i++;
            continue;
        }
        if (c == '\\' && s[i + 1]) {
            char n = s[i + 1];
            if (n == '\n') { i += 2; continue; }   // line continuation
            sbput1(&w, n); sbput1(&rw, n); had = 1; i += 2; continue;
        }
        if (c == '\'') {
            size_t k = i + 1; while (s[k] && s[k] != '\'') k++;
            sbput(&w, s + i + 1, k - i - 1);
            sbput(&rw, s + i + 1, k - i - 1);
            had = 1; i = (s[k] ? k + 1 : k); continue;
        }
        if (c == '"') {
            size_t k = i + 1; had = 1;
            SB inner; memset(&inner, 0, sizeof(inner));
            while (s[k] && s[k] != '"') {
                if (s[k] == '\\' && s[k+1] && strchr("\"\\$`", s[k+1])) { sbput1(&inner, s[k+1]); k += 2; continue; }
                sbput1(&inner, s[k]); k++;
            }
            // raw form: keep everything (incl. $) as written inside the quotes
            sbput(&rw, s + i + 1, k - i - 1);
            expandInto(&w, inner.p ? inner.p : "", inner.n, 1);
            free(inner.p);
            i = (s[k] ? k + 1 : k); continue;
        }
        if (c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '|' || c == '&' ||
            c == '<' || c == '>') {
            if (had) break;
            if (c == '\n') { t->tok = T_NEWLINE; t->pos = i + 1; t->line++; free(w.p); free(rw.p); return 1; }
            // operator?
            if (c == ';' || c == '|' || c == '&' || c == '<' || c == '>') {
                t->op[0] = c; t->op[1] = 0; size_t k = i + 1;
                if ((c == '&' && s[k] == '&') || (c == '|' && s[k] == '|') ||
                    (c == '<' && s[k] == '<') || (c == '>' && s[k] == '>')) { t->op[1] = s[k]; t->op[2] = 0; i = k + 1; }
                else i = k;
                // 2>&1 style: a digit right before an operator was consumed as part of a word
                t->tok = T_OP; t->pos = i; free(w.p); free(rw.p); return 1;
            }
            i++; continue;   // skip spaces
        }
        // word char: take a $VAR/$()/${}/` chunk raw, expand it for the word
        if (c == '$' || c == '`') {
            size_t k = i;
            if (c == '`') { k = i + 1; while (s[k] && s[k] != '`') k++; if (s[k]) k++; }
            else if (s[i+1] == '{') { k = i + 2; while (s[k] && s[k] != '}') k++; if (s[k]) k++; }
            else if (s[i+1] == '(') { int d = 0; k = i + 1; do { if (s[k] == '(') d++; else if (s[k] == ')') d--; k++; } while (s[k] && d); }
            else { k = i + 1; while (s[k] && (isalnum((unsigned char)s[k]) || s[k] == '_')) k++; }
            sbput(&rw, s + i, k - i);
            SB chunk; memset(&chunk, 0, sizeof(chunk));
            sbput(&chunk, s + i, k - i);
            expandInto(&w, chunk.p ? chunk.p : "", chunk.n, 1);
            free(chunk.p);
            had = 1; i = k; continue;
        }
        sbput1(&w, c); sbput1(&rw, c); had = 1; i++;
    }
    if (!had) { t->tok = T_EOF; free(w.p); free(rw.p); return 0; }
    strncpy(t->word, w.p ? w.p : "", sizeof(t->word) - 1); t->word[sizeof(t->word) - 1] = 0;
    strncpy(t->raw, rw.p ? rw.p : "", sizeof(t->raw) - 1); t->raw[sizeof(t->raw) - 1] = 0;
    free(w.p); free(rw.p);
    t->tok = T_WORD; t->pos = i; return 1;
}

static void tnext(Tok *t) { readword(t); }

// ---------------------------------------------------------------------------
// redirections attached to a command
// ---------------------------------------------------------------------------
typedef struct { int fd; char *path; int flags; int dupfd; } Redir;
typedef struct { Redir r[16]; int n; } Redirs;

static int applyRedirs(const Redirs *rd, const char **inPath, int *fdout, int *fderr) {
    for (int i = 0; i < rd->n; i++) {
        const Redir *r = &rd->r[i];
        if (r->dupfd >= 0) {
            if (r->fd == 1) *fdout = r->dupfd;
            else if (r->fd == 2) *fderr = r->dupfd;
            else if (r->fd == 0) *inPath = "<&dup";     // rare; not supported via addopen
            continue;
        }
        if (r->fd == 0) {
            // stdin: remembered as a path; the child opens it itself (addopen)
            *inPath = r->path;
            continue;
        }
        int flags = r->flags;
        int fd = open(r->path, flags, 0644);
        if (fd < 0) { fprintf(stderr, "minish: cannot open %s: %s\n", r->path, strerror(errno)); return 2; }
        if (r->fd == 1) *fdout = fd;
        else if (r->fd == 2) *fderr = fd;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// parser + executor for a command LIST (recursive through if/for)
// ---------------------------------------------------------------------------
static int isBuiltin(const char *w) {
    return !strcmp(w, "echo") || !strcmp(w, "cd") || !strcmp(w, "export") || !strcmp(w, "unset") ||
           !strcmp(w, "exit") || !strcmp(w, ":") || !strcmp(w, "true") || !strcmp(w, "false") ||
           !strcmp(w, "shift") || !strcmp(w, "set") || !strcmp(w, "return") || !strcmp(w, "rm");
}

/* minish rm -r(f): recursive removal through the shims (unlink/rmdir map /var/jb
 * to the bindfs). busybox rm cannot be used here: its raw unlinkat/rmdir bypass
 * the C rebinds and EPERM on real paths (observed with the stale var/jb cleanup). */
static int minish_rm_tree(const char *p) {
    struct stat st; if (lstat(p, &st) != 0) return errno == ENOENT ? 0 : 1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(p);
        if (!d) return 1;
        struct dirent *e;
        int rc = 0;
        while ((e = readdir(d)) != NULL) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char sub[2048]; snprintf(sub, sizeof(sub), "%s/%s", p, e->d_name);
            rc |= minish_rm_tree(sub);
        }
        closedir(d);
        if (rmdir(p) != 0) { fprintf(stderr, "sh: rm: %s: %s\n", p, strerror(errno)); rc = 1; }
        return rc;
    }
    if (unlink(p) != 0) { fprintf(stderr, "sh: rm: %s: %s\n", p, strerror(errno)); return 1; }
    return 0;
}

static int runBuiltin(char **argv, int fdout) {
    const char *c = argv[0];
    if (!strcmp(c, "true") || !strcmp(c, ":")) return 0;
    if (!strcmp(c, "false")) return 1;
    if (!strcmp(c, "cd")) { const char *d = argv[1] ? argv[1] : "/"; if (chdir(d) != 0) { fprintf(stderr, "sh: cd: %s: %s\n", d, strerror(errno)); return 1; } return 0; }
    if (!strcmp(c, "rm")) {
        int force = 0, start = 1;
        for (start = 1; argv[start] && argv[start][0] == '-' && argv[start][1]; start++) {
            if (strcmp(argv[start], "--") == 0) { start++; break; }
            for (const char *f = argv[start] + 1; *f; f++) if (*f == 'f') force = 1; else if (*f == 'r' || *f == 'R') ; else { fprintf(stderr, "sh: rm: -%c: unsupported flag\n", *f); return 1; }
        }
        if (!argv[start]) { fprintf(stderr, "sh: rm: missing operand\n"); return 1; }
        int rc = 0;
        for (int i = start; argv[i]; i++) {
            if (minish_rm_tree(argv[i]) != 0 && !force) rc = 1;
        }
        return rc;
    }
    if (!strcmp(c, "exit")) {
        g_exitRequested = 1;
        g_exitStatus = (argv[1] ? atoi(argv[1]) : g_status) & 255;
        return g_exitStatus;
    }
    if (!strcmp(c, "return")) return argv[1] ? atoi(argv[1]) : g_status;
    if (!strcmp(c, "export")) {
        for (int i = 1; argv[i]; i++) {
            char *eq = strchr(argv[i], '=');
            if (eq) { *eq = 0; varset(argv[i], eq + 1, 1); *eq = '='; setenv(argv[i], eq + 1, 1); }
            else { for (int j = 0; j < g_nv; j++) if (!strcmp(g_v[j].name, argv[i])) g_v[j].exported = 1; }
        }
        return 0;
    }
    if (!strcmp(c, "unset")) { for (int i = 1; argv[i]; i++) varunset(argv[i]); return 0; }
    if (!strcmp(c, "set")) return 0;   // ignore -e etc (treated best-effort)
    if (!strcmp(c, "shift")) return 0;
    if (!strcmp(c, "echo")) {
        // echo is also a busybox applet, but running it inline avoids a spawn
        int noNL = 0, i = 1;
        if (argv[1] && (!strcmp(argv[1], "-n") || !strcmp(argv[1], "-e") || !strcmp(argv[1], "-ne") || !strcmp(argv[1], "-en"))) { noNL = !strcmp(argv[1], "-n") || !strcmp(argv[1], "-ne") || !strcmp(argv[1], "-en"); i = 2; }
        for (; argv[i]; i++) { if (i > (noNL ? 2 : 1)) dprintf(fdout, " "); dprintf(fdout, "%s", argv[i]); }
        if (!noNL) dprintf(fdout, "\n");
        return 0;
    }
    return -1;
}

// (runSimple retained for API shape; not used by the parser loop)
static int runSimple(char **argv, Redirs *rd) {
    (void)argv; (void)rd;
    return -1;
}

// split argv words into (assignments, command+args)
typedef struct { char **w; int n; } WList;
static void wladd(WList *l, const char *w) { l->w = realloc(l->w, sizeof(char *) * (size_t)(l->n + 2)); l->w[l->n++] = strdup(w); l->w[l->n] = NULL; }

// forward decl for compound commands
static int runProgram(Tok *t, const char *inPath, int fdout, int stopOnStatus);

// parse+run one pipeline (commands possibly joined by |). Returns status.
// inPath: when set, the command's stdin is this file (opened by the child; addopen).
static _Thread_local const char *g_pipeStdin = NULL;
static _Thread_local int g_depth = 0;                 // runPipeline/runlist 入れ子の深さ(debug log用)
static int runPipeline(Tok *t, int fdout) {
    int depth = ++g_depth;
    const char *effectiveIn = g_pipeStdin;
    // gather words + redirs for the first command
    char *cmdTmp = NULL;
    WList args; memset(&args, 0, sizeof(args));
    Redirs rd; memset(&rd, 0, sizeof(rd));
    int status = 0;
    int hasCmd = 0;
    int stage = 0;
    int fderr = 2;
    char *stageFile = NULL;
    mdlog("d%d runPipeline entry: g_pipeStdin=%p[%.24s] fdout=%d eff=%p[%.24s]", depth,
          (void*)g_pipeStdin, g_pipeStdin ?: "", fdout,
          (void*)effectiveIn, effectiveIn ?: "");

    while (1) {
        if (t->tok == T_WORD) {
            wladd(&args, t->word); hasCmd = 1;
            tnext(t);
        } else if (t->tok == T_OP && (t->op[0] == '<' || t->op[0] == '>')) {
            // redirection; a leading fd digit may have been consumed as a standalone word
            int fd = (t->op[0] == '<') ? 0 : 1;
            if (args.n > 0 && args.w[args.n - 1][0] && args.w[args.n - 1][1] == 0 &&
                isdigit((unsigned char)args.w[args.n - 1][0])) {
                fd = args.w[args.n - 1][0] - '0';
                free(args.w[--args.n]); args.w[args.n] = NULL;
                if (args.n == 0) hasCmd = 0;
            }
            char op1 = t->op[0], op2 = t->op[1];
            tnext(t);
            int dupfd = -1;
            // ">&N" / "2>&N": the & may arrive as its own operator token before the number
            if (t->tok == T_OP && t->op[0] == '&' && t->op[1] == 0) { tnext(t); }
            if (t->tok != T_WORD) { terr(t, "redirect target expected"); return 2; }
            if (t->word[0] == '&') {
                dupfd = atoi(t->word + 1);
            } else if (isdigit((unsigned char)t->word[0]) && (op1 == '>') &&
                       (fd == 1 || fd == 2)) {
                // bare "2> 1" after an '&' op — dubious, treat as dup only with &
                dupfd = -1;
            }
            if (op1 == '<' && op2 == '<') { terr(t, "heredoc unsupported"); return 2; }
            if (rd.n >= 16) { terr(t, "too many redirects"); return 2; }
            Redir *r = &rd.r[rd.n++];
            r->fd = fd; r->dupfd = dupfd;
            r->path = strdup(t->word + (t->word[0] == '&' ? 1 : 0));
            r->flags = (dupfd >= 0) ? 0 : ((op1 == '<') ? O_RDONLY : ((op2 == '>') ? O_WRONLY | O_CREAT | O_APPEND : O_WRONLY | O_CREAT | O_TRUNC));
            tnext(t);
        } else if (t->tok == T_OP && t->op[0] == '|' && t->op[1] == 0) {
            // pipe: run what we have with stdout to a temp file; then continue the pipeline
            if (!hasCmd) { terr(t, "expected command before |"); return 2; }
            if (!stageFile) stageFile = tmpfile_new();
            int nfd = open(stageFile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            mdlog("pipe stage(%d): %s -> stageFile=%s nfd=%d", stage, args.w[0] ?: "-", stageFile, nfd);
            {
                int rc;
                int p_out = nfd, p_err = 2;
                const char *p_in = effectiveIn;
                if (nfd < 0) rc = 2;
                else if (applyRedirs(&rd, &p_in, &p_out, &p_err) != 0) rc = 2;
                else if (isBuiltin(args.w[0])) { rc = runBuiltin(args.w, p_out); fflush(stdout); }
                else rc = exec_any(args.w[0], args.w, p_in, p_out, p_err);
                if (nfd >= 0) close(nfd);
                status = rc;
            }
            for (int i = 0; i < rd.n; i++) free(rd.r[i].path);
            rd.n = 0;
            {
                struct stat st;
                if (stat(stageFile, &st) == 0) mdlog("pipe stage(%d) wrote %lld bytes", stage, (long long)st.st_size);
                else mdlog("pipe stage(%d) stat failed errno=%d", stage, errno);
            }
            // next stage reads stageFile
            stage++;
            // prepare stdin for the next command
            while (t->tok == T_NEWLINE) tnext(t);   // tolerate newlines after |
            // reset args for the next command and inject < stageFile at exec time
            for (int i = 0; i < args.n; i++) free(args.w[i]);
            args.n = 0; args.w = realloc(args.w, sizeof(char *)); args.w[0] = NULL;
            hasCmd = 0;
            mdlog("d%d pipe recurse: inPath=%s", depth, stageFile);
            const char *prevStdin = g_pipeStdin;    // save: 再帰後に復元(ダングリング防止)
            g_pipeStdin = stageFile;
            int rc2 = runPipeline(t, fdout);
            g_pipeStdin = prevStdin;                // restore: 以後に誰も解放済みバッファを参照しない
            free(stageFile);
            return rc2;
        } else break;
    }
    if (!hasCmd) {
        // assignments only?
        for (int i = 0; i < rd.n; i++) free(rd.r[i].path);
        return 0;
    }
    // split leading assignments
    int firstCmd = 0;
    while (firstCmd < args.n && strchr(args.w[firstCmd], '=') &&
           !isdigit((unsigned char)args.w[firstCmd][0])) {
        char *eq = strchr(args.w[firstCmd], '=');
        *eq = 0;
        char *val = eq + 1;
        varset(args.w[firstCmd], val, 1);
        setenv(args.w[firstCmd], val, 1);
        firstCmd++;
    }
    { SB dbg; memset(&dbg, 0, sizeof(dbg)); for (int i = firstCmd; i < args.n; i++) { sbputs(&dbg, args.w[i]); sbputs(&dbg, " "); } mdlog("cmd: %s redirs=%d in=%s", dbg.p ?: "-", rd.n, effectiveIn ?: "stdin"); free(dbg.p); }
    int rc;
    // apply the collected redirections (stdin -> path only; fdout/fderr take open fds that
    // are closed again right after the command completes)
    const char *p_in = effectiveIn;
    mdlog("d%d pre-exec: eff=%p[%.20s] p_in=%p[%.20s] fdout=%d rd.n=%d", depth, (void*)effectiveIn, effectiveIn ?: "", (void*)p_in, p_in ?: "", fdout, rd.n);
    if (applyRedirs(&rd, &p_in, &fdout, &fderr) != 0) {
        mdlog("applyRedirs FAILED for the command above");
        rc = 2;
    } else if (firstCmd >= args.n) {
        rc = 0;
    } else if (isBuiltin(args.w[firstCmd])) {
        char **sub = &args.w[firstCmd];
        rc = runBuiltin(sub, fdout);
        fflush(stdout);
        if (rc >= 1000000) { /* exit builtin */ status = rc - 1000000; rc = 1000000 + status; }
    } else {
        rc = exec_any(args.w[firstCmd], &args.w[firstCmd], p_in, fdout, fderr);
    }
    if (fdout > 2) close(fdout);
    if (fderr > 2) close(fderr);
    for (int i = 0; i < rd.n; i++) free(rd.r[i].path);
    for (int i = 0; i < args.n; i++) free(args.w[i]);
    free(args.w);
    { mdlog("d%d pipeline done rc=%d", depth, rc); }
    return rc;
}

// run a LIST until EOF / keyword boundary (then/else/fi/done/..)
static int runlist(const char *src, int fdin __unused, int fdout) {
    Tok t; memset(&t, 0, sizeof(t));
    t.src = strdup(src ? src : "");
    t.line = 1;
    tnext(&t);
    int rc = runProgram(&t, NULL, fdout, 0);
    free(t.src);
    return rc;
}

static int runProgram(Tok *t, const char *inPath, int fdout, int stopOnStatus) {
    int rd = ++g_depth;
    mdlog("d%d runProgram enter word=%s fdout=%d", rd, t->tok == T_WORD ? t->word : (t->tok == T_OP ? t->op : "-"), fdout);
    --g_depth; rd = g_depth; (void)rd;
    int status = 0;
    int runNext = 1;
    // consume tokens up to the next separator (used to skip the right side of `&&`/`||`)
    #define SKIPNEXT() do { \
        while (t->tok != T_EOF && t->tok != T_NEWLINE && !(t->tok == T_OP && (t->op[0] == ';' || t->op[0] == '&' || t->op[0] == '|'))) tnext(t); \
        while (t->tok == T_NEWLINE) tnext(t); \
    } while (0)
    while (t->tok != T_EOF && !g_exitRequested) {
        if (!runNext) {
            SKIPNEXT();
            if (t->tok == T_EOF) break;
            if (t->tok == T_OP && t->op[0] == ';' ) { tnext(t); runNext = 1; }
            else if (t->tok == T_OP && t->op[0] == '|' && t->op[1] == '|') { tnext(t); runNext = 1; }
            else if (t->tok == T_OP && t->op[0] == '&' && t->op[1] == '&') { tnext(t); runNext = 0; }
            else runNext = 1;
            if (!runNext) continue;
        }
        if (t->tok == T_NEWLINE) { tnext(t); runNext = 1; continue; }
        // compound keywords
        if (t->tok == T_WORD && !strcmp(t->word, "if")) {
            tnext(t);
            // condition list until 'then'
            SB cond; memset(&cond, 0, sizeof(cond));
            int depth = 0;
            while (t->tok != T_EOF) {
                if (t->tok == T_WORD && !strcmp(t->word, "then") && depth == 0) { tnext(t); break; }
                if (t->tok == T_WORD && (!strcmp(t->word, "if") || !strcmp(t->word, "for") || !strcmp(t->word, "while"))) depth++;
                if (t->tok == T_WORD && !strcmp(t->word, "fi") && depth) depth--;
                if (t->tok == T_NEWLINE) sbputs(&cond, "\n"); else if (t->tok == T_WORD) { sbputs(&cond, t->raw); sbputs(&cond, " "); }
                else if (t->tok == T_OP) { sbputs(&cond, t->op); sbputs(&cond, " "); }
                tnext(t);
            }
            int crc = runProgram2(cond.p ? cond.p : "");
            free(cond.p);
            if (crc == 0) {
                // then-branch until elif/else/fi
                SB body; memset(&body, 0, sizeof(body));
                int stop = 0;
                depth = 0;
                while (t->tok != T_EOF && !stop) {
                    if (t->tok == T_WORD && depth == 0 &&
                        (!strcmp(t->word, "elif") || !strcmp(t->word, "else") || !strcmp(t->word, "fi"))) { stop = 1; break; }
                    if (t->tok == T_WORD && (!strcmp(t->word, "if") || !strcmp(t->word, "for") || !strcmp(t->word, "while") || !strcmp(t->word, "case"))) depth++;
                    if (t->tok == T_WORD && !strcmp(t->word, "fi") && depth) depth--;
                    if (t->tok == T_NEWLINE) sbputs(&body, "\n");
                    else if (t->tok == T_WORD) { sbputs(&body, t->raw); sbputs(&body, " "); }
                    else if (t->tok == T_OP) { sbputs(&body, t->op); sbputs(&body, " "); }
                    tnext(t);
                }
                status = runlist(body.p ? body.p : "", 0, fdout);
                free(body.p);
                // skip to fi
                while (t->tok != T_EOF && strcmp(t->word, "fi")) tnext(t);
                if (t->tok == T_WORD) tnext(t);
            } else {
                // skip to elif/else/fi
                SB savedWord; memset(&savedWord, 0, sizeof(savedWord));
                int depth = 0; int found = 0; char kw[16] = "";
                while (t->tok != T_EOF && !found) {
                    if (t->tok == T_WORD) {
                        if (!strcmp(t->word, "if") || !strcmp(t->word, "for") || !strcmp(t->word, "while")) depth++;
                        else if (!strcmp(t->word, "fi")) { if (depth) depth--; else { found = 1; strcpy(kw, "fi"); } }
                        else if (depth == 0 && (!strcmp(t->word, "elif") || !strcmp(t->word, "else"))) { found = 1; strcpy(kw, t->word); }
                    }
                    if (!found) tnext(t);
                }
                if (found && !strcmp(kw, "elif")) {
                    // re-dispatch as a fresh if: emulate by recursion over the same token stream
                    tnext(t);
                    // build a synthetic "if ..." — simplest: recursive call via runProgram on the rest
                    // NOTE: this runs the elif-chain correctly because runProgram handles 'if' again
                    SB rest; memset(&rest, 0, sizeof(rest));
                    int d2 = 0;
                    while (t->tok != T_EOF) {
                        if (t->tok == T_WORD && !strcmp(t->word, "fi") && d2 == 0) { tnext(t); break; }
                        if (t->tok == T_WORD && (!strcmp(t->word, "if") || !strcmp(t->word, "for"))) d2++;
                        if (t->tok == T_WORD && !strcmp(t->word, "fi") && d2) d2--;
                        if (t->tok == T_NEWLINE) sbputs(&rest, "\n");
                        else if (t->tok == T_WORD) { sbputs(&rest, t->raw); sbputs(&rest, " "); }
                        else if (t->tok == T_OP) { sbputs(&rest, t->op); sbputs(&rest, " "); }
                        tnext(t);
                    }
                    SB full; memset(&full, 0, sizeof(full));
                    sbputs(&full, "if "); sbputs(&full, rest.p ? rest.p : "");
                    status = runlist(full.p, 0, fdout);
                    free(rest.p); free(full.p);
                } else if (found && !strcmp(kw, "else")) {
                    tnext(t);
                    SB body; memset(&body, 0, sizeof(body));
                    int d3 = 0;
                    while (t->tok != T_EOF) {
                        if (t->tok == T_WORD && !strcmp(t->word, "fi") && d3 == 0) { tnext(t); break; }
                        if (t->tok == T_WORD && (!strcmp(t->word, "if") || !strcmp(t->word, "for") || !strcmp(t->word, "while"))) d3++;
                        if (t->tok == T_WORD && !strcmp(t->word, "fi") && d3) d3--;
                        if (t->tok == T_NEWLINE) sbputs(&body, "\n");
                        else if (t->tok == T_WORD) { sbputs(&body, t->raw); sbputs(&body, " "); }
                        else if (t->tok == T_OP) { sbputs(&body, t->op); sbputs(&body, " "); }
                        tnext(t);
                    }
                    status = runlist(body.p ? body.p : "", 0, fdout);
                    free(body.p);
                } else if (found && !strcmp(kw, "fi")) {
                    tnext(t);
                }
            }
            continue;
        }
        if (t->tok == T_WORD && !strcmp(t->word, "for")) {
            tnext(t);
            if (t->tok != T_WORD) { terr(t, "for: variable expected"); return 2; }
            char varname[128]; snprintf(varname, sizeof(varname), "%s", t->word);
            tnext(t);
            if (t->tok == T_WORD && !strcmp(t->word, "in")) tnext(t);
            // collect words until ; or newline
            WList items; memset(&items, 0, sizeof(items));
            while (t->tok != T_EOF && t->tok != T_NEWLINE && !(t->tok == T_OP && t->op[0] == ';')) {
                if (t->tok == T_WORD) wladd(&items, t->word);
                tnext(t);
            }
            if (t->tok != T_EOF) tnext(t);   // skip ; or newline
            while (t->tok == T_NEWLINE) tnext(t);
            // expect do ... done
            if (t->tok != T_WORD || strcmp(t->word, "do")) { terr(t, "for: do expected"); return 2; }
            tnext(t);
            SB body; memset(&body, 0, sizeof(body));
            int depth = 0;
            while (t->tok != T_EOF) {
                if (t->tok == T_WORD && !strcmp(t->word, "done") && depth == 0) { tnext(t); break; }
                if (t->tok == T_WORD && (!strcmp(t->word, "for") || !strcmp(t->word, "while") || !strcmp(t->word, "if"))) depth++;
                if (t->tok == T_WORD && (!strcmp(t->word, "done") || !strcmp(t->word, "fi")) && depth) depth--;
                if (t->tok == T_NEWLINE) sbputs(&body, "\n");
                else if (t->tok == T_WORD) { sbputs(&body, t->raw); sbputs(&body, " "); }
                else if (t->tok == T_OP) { sbputs(&body, t->op); sbputs(&body, " "); }
                tnext(t);
            }
            for (int i = 0; i < items.n && !g_exitRequested; i++) {
                varset(varname, items.w[i], 0);
                mdlog("for iter: var %s = %s", varname, items.w[i] ?: "(nil)");
                status = runlist(body.p ? body.p : "", 0, fdout);
            }
            for (int i = 0; i < items.n; i++) free(items.w[i]);
            free(items.w); free(body.p);
            continue;
        }
        if (t->tok == T_WORD && !strcmp(t->word, "while")) {
            tnext(t);
            SB cond; memset(&cond, 0, sizeof(cond));
            int depth = 0;
            while (t->tok != T_EOF) {
                if (t->tok == T_WORD && !strcmp(t->word, "do") && depth == 0) { tnext(t); break; }
                if (t->tok == T_WORD && !strcmp(t->word, "if")) depth++;
                if (t->tok == T_WORD && !strcmp(t->word, "fi") && depth) depth--;
                if (t->tok == T_NEWLINE) sbputs(&cond, "\n");
                else if (t->tok == T_WORD) { sbputs(&cond, t->raw); sbputs(&cond, " "); }
                else if (t->tok == T_OP) { sbputs(&cond, t->op); sbputs(&cond, " "); }
                tnext(t);
            }
            SB body; memset(&body, 0, sizeof(body));
            while (t->tok != T_EOF) {
                if (t->tok == T_WORD && !strcmp(t->word, "done")) { tnext(t); break; }
                if (t->tok == T_WORD && !strcmp(t->word, "if")) depth++;
                if (t->tok == T_WORD && !strcmp(t->word, "fi") && depth) depth--;
                if (t->tok == T_NEWLINE) sbputs(&body, "\n");
                else if (t->tok == T_WORD) { sbputs(&body, t->raw); sbputs(&body, " "); }
                else if (t->tok == T_OP) { sbputs(&body, t->op); sbputs(&body, " "); }
                tnext(t);
            }
            int guard = 0;
            while (!g_exitRequested && runProgram2(cond.p ? cond.p : "") == 0 && !g_exitRequested) {
                status = runlist(body.p ? body.p : "", 0, fdout);
                if (++guard > 100000) break;
            }
            free(cond.p); free(body.p);
            continue;
        }
        if (t->tok == T_WORD && !strcmp(t->word, "case")) { terr(t, "case unsupported"); return 2; }
        if (t->tok == T_WORD && (!strcmp(t->word, "fi") || !strcmp(t->word, "done") || !strcmp(t->word, "then") || !strcmp(t->word, "else") || !strcmp(t->word, "do") || !strcmp(t->word, "elif"))) {
            // boundary token: let the caller (loop handlers) consume it
            return status;
        }
        // simple command / pipeline with && || ;
        if (!runNext) return status;
        int rc = runPipeline(t, fdout);
        if (rc >= 1000000) return rc;   // exit
        status = rc;
        if (t->tok == T_OP) {
            if (t->op[0] == '&' && t->op[1] == '&') { tnext(t); runNext = (status == 0); }
            else if (t->op[0] == '|' && t->op[1] == '|') { tnext(t); runNext = (status != 0); }
            else if (t->op[0] == ';') { tnext(t); runNext = 1; }
            else if (t->op[0] == '&') { tnext(t); runNext = 1; }   // background: run inline
            else tnext(t);
        } else if (t->tok == T_NEWLINE) { tnext(t); runNext = 1; }
        else if (t->tok == T_EOF) break;
        else tnext(t);
        if (stopOnStatus && status != 0) return status;
        (void)runNext;
    }
    return status;
}

// helper used by if/while handlers: run a condition list with suppressed output
static int runProgram2(const char *src) {
    return runlist(src, 0, 1);
}

// entry: minish [-c cmd] [script] [args...]
static int minish_run(int argc, char **argv) {
    int loginShell = (argc > 0 && argv && argv[0] && argv[0][0] == '-');
    // make sure the temp dir for pipes / command substitution exists
    {
        const char *td = g_tmpdir[0] ? g_tmpdir : "/var/jb/tmp";
        mkdir(td, 0755);
    }
    // positional params $1.. / $0
    const char *scriptFile = NULL;
    const char *cmdOpt = NULL;
    if (argc >= 2 && !strcmp(argv[1], "-c")) {
        if (argc >= 3) cmdOpt = argv[2];
        if (argc >= 4) { varset("0", argv[3], 0); for (int i = 4; i < argc; i++) { char b[16]; snprintf(b, 16, "%d", i - 3); varset(b, argv[i], 0); } }
        else varset("0", "sh", 0);
    } else if (argc >= 2) {
        scriptFile = argv[1];
        varset("0", argv[1], 0);
        for (int i = 2; i < argc; i++) { char b[16]; snprintf(b, 16, "%d", i - 1); varset(b, argv[i], 0); }
    } else varset("0", "sh", 0);

    if (cmdOpt) return runlist(cmdOpt, 0, 1);
    if (scriptFile) {
        FILE *fp = fopen(scriptFile, "r");
        if (!fp) { fprintf(stderr, "sh: %s: %s\n", scriptFile, strerror(errno)); return 127; }
        SB body; memset(&body, 0, sizeof(body));
        char buf[4096]; size_t r;
        while ((r = fread(buf, 1, sizeof(buf), fp)) > 0) sbput(&body, buf, r);
        fclose(fp);
        int rc = runlist(body.p ? body.p : "", 0, 1);
        free(body.p);
        return rc;
    }
    // interactive-ish: read stdin lines (not used by maintainer scripts)
    char line[8192];
    int skipLF = 0;
    for (;;) {
        if (loginShell) {
            // The in-process "PTY" is a socketpair without tty line discipline, so the
            // shell itself echoes typed bytes, handles CR as the line end, and supports
            // backspace. Bytes are read/written directly (not via stdio) so the bridge's
            // fd0/1/2 emulation sees them.
            size_t len = 0;
            int escape = 0;
            // Avoid libc's process-wide stdout buffer for the prompt: the bridge
            // routes read/write imports, not libc's internal FILE operations.
            write(STDOUT_FILENO, "\r$ ", 3);
            for (;;) {
                char c = 0;
                ssize_t n = read(STDIN_FILENO, &c, 1);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { if (len == 0) return g_status; break; }
                if (skipLF) { skipLF = 0; if (c == '\n') continue; }
                // Consume CSI/SS3 key sequences rather than executing their bytes as
                // command text. Cursor/history editing is not implemented yet.
                if (escape) {
                    if (escape == 1) escape = (c == '[' || c == 'O') ? 2 : 0;
                    else if ((unsigned char)c >= 0x40 && (unsigned char)c <= 0x7e) escape = 0;
                    continue;
                }
                if (c == 0x1b) { escape = 1; continue; }
                if (c == 0x03) { // cancel the input line, not the host process
                    len = 0; g_status = 130;
                    write(STDOUT_FILENO, "^C\r\n", 4);
                    break;
                }
                if (c == 0x04) { // EOF on an empty line; submit a partial line
                    if (len == 0) return g_status;
                    write(STDOUT_FILENO, "\r\n", 2);
                    break;
                }
                if (c == '\r' || c == '\n') {
                    skipLF = c == '\r';
                    write(STDOUT_FILENO, "\r\n", 2); break;
                }
                if (c == 0x7f || c == 0x08) {
                    if (len > 0) {
                        // Remove a whole UTF-8 code point, not just its final byte.
                        do { len--; } while (len > 0 && ((unsigned char)line[len] & 0xc0) == 0x80);
                        write(STDOUT_FILENO, "\b \b", 3);
                    }
                    continue;
                }
                if ((unsigned char)c < 0x20 && c != '\t') continue;
                if (len < sizeof(line) - 2) {
                    line[len++] = c;
                    write(STDOUT_FILENO, &c, 1);
                }
            }
            if (len == 0) continue;
            line[len] = '\n';
            line[len + 1] = '\0';
            g_status = runlist(line, 0, 1);
            if (g_exitRequested) return g_exitStatus;
            fflush(stdout);
            continue;
        }
        if (!fgets(line, sizeof(line), stdin)) break;
        g_status = runlist(line, 0, 1);
        if (g_exitRequested) return g_exitStatus;
        fflush(stdout);
    }
    return g_status;
}

__attribute__((visibility("default")))
int minish_main(int argc, char **argv) {
    g_status = 0;
    g_exitRequested = 0;
    g_exitStatus = 0;
    g_pipeStdin = NULL;
    g_depth = 0;
    int result = minish_run(argc, argv);
    if (g_exitRequested) result = g_exitStatus;
    for (int i = 0; i < g_nv; i++) {
        free(g_v[i].name);
        free(g_v[i].value);
        memset(&g_v[i], 0, sizeof(g_v[i]));
    }
    g_nv = 0;
    if (dbg_open >= 0) { close(dbg_open); dbg_open = -1; }
    return result;
}
