// Escapist — rootless packages offered as roothide ones. See EKRootlessIndex.h.
//
// roothide's Sileo shows a rootless package as "not updated for roothide" and sends the user to
// RootHide Patcher by hand. With the mode on, the package indexes list rootless packages as roothide
// ones, so Sileo / Zebra / apt install them like any other; the .deb that arrives is still rootless,
// and the guest converts it with Patcher's patch.sh just before dpkg unpacks it (EKSpawn.c).
#include <dirent.h>
#include <stdint.h>
#include <sys/stat.h>
#include "EKRootlessIndex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define MARK "X-Escapist-Rootless: yes"
#define OLD_PRE "X-Escapist-Pre-Depends: "

bool ek_rootless_is_index(const char *path)
{
    if (path == NULL) return false;
    size_t n = strlen(path);
    if (n < 10 || strcmp(path + n - 9, "_Packages") != 0) return false;
    return strstr(path, "/var/lib/apt/lists/") != NULL || strstr(path, "/var/lib/apt/sileolists/") != NULL;
}

typedef struct { char *p; size_t n, cap; bool failed; } buf_t;

static void put(buf_t *b, const char *s, size_t n)
{
    if (b->failed) return;
    if (n >= SIZE_MAX - b->n) { b->failed = true; return; }
    size_t need = b->n + n + 1;
    if (need > b->cap) {
        size_t cap = need <= SIZE_MAX / 2 ? need * 2 : need;
        char *next = realloc(b->p, cap);
        if (!next) { b->failed = true; return; }
        b->cap = cap;
        b->p = next;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}
static void puts_(buf_t *b, const char *s) { put(b, s, strlen(s)); }

// A stanza's lines (pointers into the file's text, without their newline).
typedef struct { const char *s; size_t n; } line_t;

static bool field(line_t l, const char *name, const char **value, size_t *vn)
{
    size_t k = strlen(name);
    if (l.n <= k + 1 || strncasecmp(l.s, name, k) != 0 || l.s[k] != ':') return false;
    const char *v = l.s + k + 1;
    while (v < l.s + l.n && (*v == ' ' || *v == '\t')) v++;
    *value = v;
    *vn = l.s + l.n - v;
    return true;
}

static bool is(const char *v, size_t vn, const char *s) { return vn == strlen(s) && strncmp(v, s, vn) == 0; }

// Names of packages that already have an entry this device can install (iphoneos-arm64e or all) in
// the index: "\nname\n" joined. A rootful entry (iphoneos-arm) does not count: Havoc and Chariz list
// most tweaks for both rootful and rootless, and counting the rootful one left those out (Cylinder,
// Felicity Pro: Sileo still said "Not Updated").
static bool has_native(const char *natives, const char *name, size_t n)
{
    char key[512];
    if (n + 3 > sizeof(key)) return false;
    key[0] = '\n';
    memcpy(key + 1, name, n);
    key[n + 1] = '\n';
    key[n + 2] = 0;
    return strstr(natives, key) != NULL;
}

int ek_rootless_index_rewrite(const char *path, bool convert)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) return -1;
    if (fseek(f, 0, SEEK_END)) { fclose(f); return -1; }
    long size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET)) { fclose(f); return -1; }
    char *text = malloc((size_t)size + 1);
    if (!text) { fclose(f); return -1; }
    struct stat original;
    if (fstat(fileno(f), &original)) { free(text); fclose(f); return -1; }
    size_t got = fread(text, 1, (size_t)size, f);
    if (fclose(f) != 0 || got != (size_t)size) { free(text); return -1; }
    text[got] = 0;

    // split into lines
    size_t cap = 1024, nl = 0;
    line_t *lines = malloc(cap * sizeof(line_t));
    if (!lines) { free(text); return -1; }
    for (char *s = text; *s;) {
        char *e = strchr(s, '\n');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        if (n && s[n - 1] == '\r') n--;
        if (nl == cap) {
            line_t *next = cap <= SIZE_MAX / sizeof(*lines) / 2 ? realloc(lines, cap * 2 * sizeof(*lines)) : NULL;
            if (!next) { free(lines); free(text); return -1; }
            cap *= 2;
            lines = next;
        }
        lines[nl++] = (line_t){ s, n };
        if (e == NULL) break;
        s = e + 1;
    }

    // first pass (convert): the packages with a native entry
    buf_t natives = { 0 };
    puts_(&natives, "\n");
    if (convert) {
        const char *pkg = NULL; size_t pn = 0; bool native = false;
        for (size_t i = 0; i <= nl; i++) {
            if (i == nl || lines[i].n == 0) {
                if (pkg && native) { put(&natives, pkg, pn); puts_(&natives, "\n"); }
                pkg = NULL; native = false;
                continue;
            }
            const char *v; size_t vn;
            if (field(lines[i], "Package", &v, &vn)) { pkg = v; pn = vn; }
            else if (field(lines[i], "Architecture", &v, &vn)) native = is(v, vn, "iphoneos-arm64e") || is(v, vn, "all");
            else if (is(lines[i].s, lines[i].n, MARK)) native = false;   // converted by us: not a real native entry
        }
    }

    if (natives.failed) { free(natives.p); free(lines); free(text); return -1; }
    buf_t out = { 0 };
    int changed = 0;
    size_t start = 0;
    for (size_t i = 0; i <= nl; i++) {
        if (i < nl && lines[i].n != 0) continue;
        // a stanza is lines[start, i)
        if (i > start) {
            const char *pkg = NULL, *maint = NULL, *pre = NULL, *oldpre = NULL;
            size_t pn = 0, mn = 0, prn = 0, opn = 0;
            bool rootless = false, marked = false;
            for (size_t j = start; j < i; j++) {
                const char *v; size_t vn;
                if (field(lines[j], "Package", &v, &vn)) { pkg = v; pn = vn; }
                else if (field(lines[j], "Maintainer", &v, &vn)) { maint = v; mn = vn; }
                else if (field(lines[j], "Pre-Depends", &v, &vn)) { pre = v; prn = vn; }
                else if (field(lines[j], "Architecture", &v, &vn)) rootless = is(v, vn, "iphoneos-arm64");
                else if (is(lines[j].s, lines[j].n, MARK)) marked = true;
                else if (lines[j].n > strlen(OLD_PRE) && strncmp(lines[j].s, OLD_PRE, strlen(OLD_PRE)) == 0) {
                    oldpre = lines[j].s + strlen(OLD_PRE); opn = lines[j].n - strlen(OLD_PRE);
                }
            }
            bool procursus = maint && mn >= 13 && memmem(maint, mn, "Procursus Team", 14) != NULL;
            bool special = pkg && (is(pkg, pn, "ellekit") || is(pkg, pn, "oldabi"));
            bool doConvert = convert && rootless && !marked && pkg && !procursus && !special && !has_native(natives.p, pkg, pn);
            bool doRevert = !convert && marked;
            if (doConvert || doRevert) changed++;
            bool wrotePre = false;
            for (size_t j = start; j < i; j++) {
                const char *v; size_t vn;
                line_t l = lines[j];
                if (doConvert && field(l, "Architecture", &v, &vn)) { puts_(&out, "Architecture: iphoneos-arm64e\n"); continue; }
                if (doConvert && field(l, "Pre-Depends", &v, &vn)) {
                    puts_(&out, "Pre-Depends: " EK_ROOTLESS_PREDEPENDS ", "); put(&out, v, vn); puts_(&out, "\n");
                    wrotePre = true;
                    continue;
                }
                if (doRevert) {
                    if (field(l, "Architecture", &v, &vn)) { puts_(&out, "Architecture: iphoneos-arm64\n"); continue; }
                    if (is(l.s, l.n, MARK)) continue;
                    if (l.n >= strlen(OLD_PRE) && strncmp(l.s, OLD_PRE, strlen(OLD_PRE)) == 0) continue;
                    if (field(l, "Pre-Depends", &v, &vn)) {
                        if (oldpre && opn) { puts_(&out, "Pre-Depends: "); put(&out, oldpre, opn); puts_(&out, "\n"); }
                        continue;
                    }
                }
                put(&out, l.s, l.n);
                puts_(&out, "\n");
            }
            if (doConvert) {
                if (!wrotePre) puts_(&out, "Pre-Depends: " EK_ROOTLESS_PREDEPENDS "\n");
                if (pre && prn) { puts_(&out, OLD_PRE); put(&out, pre, prn); puts_(&out, "\n"); }
                puts_(&out, MARK "\n");
            }
            puts_(&out, "\n");
        }
        start = i + 1;
    }

    int result = out.failed ? -1 : changed;
    if (result > 0) {
        char *tmp = NULL;
        if (asprintf(&tmp, "%s.escapist-XXXXXX", path) < 0) result = -1;
        else {
            int fd = mkstemp(tmp);
            FILE *w = fd < 0 ? NULL : fdopen(fd, "wb");
            if (!w) {
                if (fd >= 0) close(fd);
                result = -1;
            } else {
                bool complete = fchmod(fd, original.st_mode & 0777) == 0 && fwrite(out.p, 1, out.n, w) == out.n;
                if (fclose(w) != 0 || !complete || rename(tmp, path) != 0) result = -1;
            }
            if (fd >= 0 && result < 0) unlink(tmp);
            free(tmp);
        }
    }
    free(out.p);
    free(natives.p);
    free(lines);
    free(text);
    return result;
}

int ek_rootless_index_rewrite_all(const char *jbroot, bool convert, int *files)
{
    static const char *dirs[] = { "/var/lib/apt/lists", "/var/lib/apt/sileolists" };
    bool failed = false;
    int packages = 0, nfiles = 0;
    for (int d = 0; d < 2; d++) {
        char dir[1024];
        snprintf(dir, sizeof(dir), "%s%s", jbroot, dirs[d]);
        DIR *dp = opendir(dir);
        if (dp == NULL) continue;
        struct dirent *e;
        while ((e = readdir(dp)) != NULL) {
            char path[2048];
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
            if (!ek_rootless_is_index(path)) continue;
            int c = ek_rootless_index_rewrite(path, convert);
            if (c < 0) failed = true;
            if (c > 0) { nfiles++; packages += c; }
        }
        closedir(dp);
    }
    if (files) *files = nfiles;
    return failed ? -1 : packages;
}
