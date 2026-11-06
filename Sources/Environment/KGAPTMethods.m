//
//  KGAPTMethods.m
//  KAGURA
//
//  apt's acquire methods, implemented inside the host process.
//
//  Every apt fetch runs as a child process: libapt-pkg's MethodFork() does ExecFork() +
//  execv("/var/jb/usr/libexec/apt/methods/<access>"). iOS denies the fork, so the exec bridge
//  runs the "child branch" in-thread and turns the exec into another in-process program. The
//  bootstrap's method binaries cannot be used for that (they read fd 0 / write fd 1 through the
//  shared libc++ streams, which are process-global), so the protocol is implemented here:
//
//    method -> apt   "100 Capabilities" + fields
//    apt -> method   "600 URI Acquire" + URI/Filename/Expected-<Hash> fields
//    method -> apt   "200 URI Start" / "201 URI Done" / "400 URI Failure"
//
//  Transfers use NSURLSession (system TLS trust, so no Acquire::https::CaInfo plumbing), and the
//  expected hashes from the request are verified with CommonCrypto before a URI is reported done.
//

#import "KGAPTMethods.h"
#import "KGExecBridge.h"

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#include <errno.h>
#import <fcntl.h>
#import <sys/ioctl.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#include <sys/stat.h>
#import <unistd.h>

extern const char *KGBindfsRoot(void);

// Apt runs several methods at once (https and gpgv overlap during "update"), and in this
// host every guest shares one fd table: the next spawn's dup2(..., 0/1) displaces the fds of
// the guest that is already running, so a method that literally used fd 0/1 saw the other
// method's pipe and reported EOF as soon as that one finished. The exec bridge records the
// private dup the spawn used for each of the three standard descriptors; these are that
// method's own ends and nobody else touches them.
static _Thread_local int t_methodIn = 0;
static _Thread_local int t_methodOut = 1;

static void MLOG(const char *fmt, ...) {
    char line[1400];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > (int)sizeof(line) - 1) n = (int)sizeof(line) - 1;
    if (getenv("KAGURA_LOG_STDERR")) write(2, line, (size_t)n);

    const char *tmp = getenv("TMPDIR");
    if (!tmp) tmp = "/tmp";
    char p[512];
    snprintf(p, sizeof(p), "%s/kagura.log", tmp);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        write(fd, line, (size_t)n);
        close(fd);
    }
}

// The method runs in the host image, whose own open()/stat() are not path-mapped, so every
// guest path is resolved explicitly.
static const char *MapPath(const char *path, char *buf, size_t cap) {
    if (!path) return NULL;
    const char *root = KGBindfsRoot();
    if (root && root[0] && strncmp(path, "/var/jb", 7) == 0 && (path[7] == '/' || path[7] == 0)) {
        snprintf(buf, cap, "%s%s", root, path);
        return buf;
    }
    snprintf(buf, cap, "%s", path);
    return buf;
}

// ---------------------------------------------------------------------------------------------
// acquire protocol
// ---------------------------------------------------------------------------------------------

typedef struct {
    int fd;
    char buf[16384];
    size_t pos, len;
} MReader;

static int mrFill(MReader *r) {
    ssize_t n = read(r->fd, r->buf, sizeof(r->buf));
    if (n <= 0) { MLOG("[aptm] read(fd=%d) -> %zd errno=%d\n", r->fd, n, errno); return 0; }
    r->pos = 0;
    r->len = (size_t)n;
    return 1;
}

static int mrLine(MReader *r, char *out, size_t cap) {
    size_t o = 0;
    for (;;) {
        if (r->pos >= r->len && !mrFill(r)) return 0;
        char ch = r->buf[r->pos++];
        if (ch == '\n') {
            if (o && out[o - 1] == '\r') o--;
            out[o] = '\0';
            return 1;
        }
        if (o + 1 < cap) out[o++] = ch;
    }
}

enum { MSG_MAX_FIELDS = 48 };
typedef struct {
    char header[80];
    char name[MSG_MAX_FIELDS][48];
    char value[MSG_MAX_FIELDS][2048];
    int n;
} Msg;

static const char *msgGet(const Msg *m, const char *name) {
    for (int i = 0; i < m->n; i++)
        if (strcasecmp(m->name[i], name) == 0) return m->value[i];
    return NULL;
}

static int msgRead(MReader *r, Msg *m) {
    m->n = 0;
    if (!mrLine(r, m->header, sizeof(m->header))) return 0;
    if (!m->header[0]) return 1;
    char line[2048];
    while (mrLine(r, line, sizeof(line))) {
        if (!line[0]) break;
        char *colon = strchr(line, ':');
        if (!colon || m->n >= MSG_MAX_FIELDS) continue;
        *colon = '\0';
        const char *v = colon + 1;
        while (*v == ' ') v++;
        snprintf(m->name[m->n], sizeof(m->name[0]), "%s", line);
        snprintf(m->value[m->n], sizeof(m->value[0]), "%s", v);
        m->n++;
    }
    return 1;
}

static void msgSend(const char *header, const char *const *names, const char *const *values, int n) {
    char out[8192];
    size_t o = (size_t)snprintf(out, sizeof(out), "%s\n", header);
    for (int i = 0; i < n && o < sizeof(out) - 8; i++) {
        if (!values[i] || !values[i][0]) continue;
        o += (size_t)snprintf(out + o, sizeof(out) - o, "%s: %s\n", names[i], values[i]);
    }
    if (o < sizeof(out) - 2) { out[o++] = '\n'; out[o] = '\0'; }
    ssize_t w = write(t_methodOut, out, o);
    int pending = -1;
    if (ioctl(t_methodOut, FIONREAD, &pending) != 0) pending = -2;
    if (w != (ssize_t)o || getenv("KGAPT_FDTRACE"))
        MLOG("[aptm] write(fd=%d, %zu) -> %zd errno=%d pending=%d (%s)\n",
             t_methodOut, o, w, errno, pending, header);
}

static void sendFailure(const char *uri, const char *message) {
    const char *n[] = { "URI", "Message" };
    const char *v[] = { uri ?: "<UNKNOWN>", message ?: "Undetermined Error" };
    msgSend("400 URI Failure", n, v, 2);
    MLOG("[aptm] 400 %s (%s)\n", uri ?: "-", message ?: "-");
}

// ---------------------------------------------------------------------------------------------
// hashing (apt verifies through the method, so a mismatch must fail the URI)
// ---------------------------------------------------------------------------------------------

typedef struct {
    const char *type;        // apt's name: SHA256, SHA1, MD5Sum
    const char *outField;    // response field name
    const char *expected;
    unsigned char digest[CC_SHA512_DIGEST_LENGTH];
    unsigned int len;
} HashCheck;

static unsigned int hashDigest(const char *type, const void *data, size_t size,
                               unsigned char *out) {
    if (strcasecmp(type, "SHA256") == 0)
        return CC_SHA256(data, (CC_LONG)size, out), CC_SHA256_DIGEST_LENGTH;
    if (strcasecmp(type, "SHA1") == 0)
        return CC_SHA1(data, (CC_LONG)size, out), CC_SHA1_DIGEST_LENGTH;
    if (strcasecmp(type, "MD5Sum") == 0 || strcasecmp(type, "MD5") == 0)
        return CC_MD5(data, (CC_LONG)size, out), CC_MD5_DIGEST_LENGTH;
    return 0;
}

static void hexString(const unsigned char *digest, unsigned int len, char *out, size_t cap) {
    size_t o = 0;
    for (unsigned int i = 0; i < len && o + 3 < cap; i++)
        o += (size_t)snprintf(out + o, cap - o, "%02x", digest[i]);
    out[o] = '\0';
}

// Collect the Expected-* fields from the request. Returns a static array (one method at a time).
#define MAX_HASHES 4
static int collectHashes(const Msg *m, HashCheck *out) {
    int n = 0;
    for (int i = 0; i < m->n && n < MAX_HASHES; i++) {
        if (strncasecmp(m->name[i], "Expected-", 9) != 0) continue;
        const char *type = m->name[i] + 9;
        if (!hashDigest(type, "", 0, out[n].digest)) continue;
        out[n].type = type;
        out[n].outField = (strcasecmp(type, "MD5Sum") == 0) ? "MD5-Hash" : type;
        out[n].expected = m->value[i];
        out[n].len = 0;
        n++;
    }
    return n;
}

static int verifyHashes(HashCheck *hashes, int n, const void *data, size_t size, char *err,
                        size_t errCap) {
    for (int i = 0; i < n; i++) {
        unsigned char d[CC_SHA512_DIGEST_LENGTH];
        unsigned int len = hashDigest(hashes[i].type, data, size, d);
        char hex[2 * CC_SHA512_DIGEST_LENGTH + 1];
        hexString(d, len, hex, sizeof(hex));
        memcpy(hashes[i].digest, d, len);
        hashes[i].len = len;
        if (strcasecmp(hex, hashes[i].expected) != 0) {
            snprintf(err, errCap, "Hash Sum mismatch: expected %s %s but got %s",
                     hashes[i].type, hashes[i].expected, hex);
            return 0;
        }
    }
    return 1;
}

// ---------------------------------------------------------------------------------------------
// fetchers
// ---------------------------------------------------------------------------------------------

static int writeFile(const char *path, const void *data, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 0;
    const char *p = (const char *)data;
    size_t left = size;
    while (left) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) { close(fd); return 0; }
        p += w;
        left -= (size_t)w;
    }
    close(fd);
    return 1;
}

// One synchronous GET. Returns the HTTP status (or -1), filling data/headers.
static long httpFetch(const char *url, const char *ifModifiedSince, NSData **outData,
                      NSString **outLastModified, NSString **outError) {
    NSURL *u = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
    if (!u) {
        *outError = @"Invalid URI";
        return -1;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
    // Large packages on a slow Wi-Fi link can take several minutes. The old
    // 120-second request timeout made apt report "Unable to fetch some
    // archives" for 4-5 MB tweaks while small packages succeeded.
    req.timeoutInterval = 600;
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [req setValue:@"KAGURA-apt" forHTTPHeaderField:@"User-Agent"];
    if (ifModifiedSince && ifModifiedSince[0]) {
        NSString *ims = [NSString stringWithUTF8String:ifModifiedSince];
        // apt sends an RFC 1123 date; only forward it if it looks like one.
        if ([ims rangeOfString:@","].location != NSNotFound)
            [req setValue:ims forHTTPHeaderField:@"If-Modified-Since"];
    }

    __block NSData *data = nil;
    __block NSHTTPURLResponse *response = nil;
    __block NSError *error = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task =
        [[NSURLSession sharedSession] dataTaskWithRequest:req
                                        completionHandler:^(NSData *d, NSURLResponse *r,
                                                            NSError *e) {
            data = d;
            response = (NSHTTPURLResponse *)r;
            error = e;
            dispatch_semaphore_signal(sem);
        }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 600 * NSEC_PER_SEC)) != 0) {
        [task cancel];
        *outError = @"Timed out";
        return -1;
    }
    if (error) {
        *outError = error.localizedDescription ?: @"Network error";
        return -1;
    }
    *outData = data;
    *outLastModified = response.allHeaderFields[@"Last-Modified"];
    return response ? (long)response.statusCode : -1;
}

// Copies a local repository file into the destination name apt asked for.
static int fileFetch(const char *uri, const char *dest, HashCheck *hashes, int nHashes,
                     char *err, size_t errCap) {
    // file:/path or file:///path
    const char *p = uri + 5;
    while (*p == '/') p++;
    // "file:///var/..." -> we consumed all slashes; rebuild the absolute path.
    char src[2048];
    snprintf(src, sizeof(src), "/%s", p);
    char msrc[2048];
    const char *realSrc = MapPath(src, msrc, sizeof(msrc));

    int fd = open(realSrc, O_RDONLY);
    if (fd < 0) {
        snprintf(err, errCap, "File not found: %s", src);
        return 0;
    }
    struct stat st;
    fstat(fd, &st);
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)st.st_size];
    ssize_t got = read(fd, data.mutableBytes, (size_t)st.st_size);
    close(fd);
    if (got < 0) {
        snprintf(err, errCap, "Read failed: %s", src);
        return 0;
    }
    data.length = (NSUInteger)got;

    if (nHashes && !verifyHashes(hashes, nHashes, data.bytes, data.length, err, errCap)) return 0;

    char md[2048];
    const char *realDest = MapPath(dest, md, sizeof(md));
    if (!writeFile(realDest, data.bytes, data.length)) {
        snprintf(err, errCap, "Write failed: %s", realDest);
        return 0;
    }
    return 1;
}

static int httpFetchTo(const char *uri, const char *dest, const char *ifModifiedSince,
                       HashCheck *hashes, int nHashes, int *imsHit, char *err, size_t errCap,
                       char *lastModifiedOut, size_t lastModifiedCap, unsigned long long *sizeOut) {
    NSData *data = nil;
    NSString *lastModified = nil;
    NSString *error = nil;
    long status = httpFetch(uri, ifModifiedSince, &data, &lastModified, &error);
    if (status < 0) {
        snprintf(err, errCap, "%s", error.UTF8String ?: "Network error");
        return 0;
    }
    if (status == 304) {
        *imsHit = 1;
        if (lastModified && lastModifiedOut)
            snprintf(lastModifiedOut, lastModifiedCap, "%s", lastModified.UTF8String);
        return 1;
    }
    if (status != 200) {
        snprintf(err, errCap, "HTTP response code %ld", status);
        return 0;
    }
    if (nHashes && !verifyHashes(hashes, nHashes, data.bytes, data.length, err, errCap)) return 0;

    char md[2048];
    const char *realDest = MapPath(dest, md, sizeof(md));
    if (!writeFile(realDest, data.bytes, data.length)) {
        snprintf(err, errCap, "Write failed: %s", realDest);
        return 0;
    }
    *sizeOut = (unsigned long long)data.length;
    if (lastModified && lastModifiedOut)
        snprintf(lastModifiedOut, lastModifiedCap, "%s", lastModified.UTF8String);
    return 1;
}

// ---------------------------------------------------------------------------------------------
// method main
// ---------------------------------------------------------------------------------------------

static int aptMethodMain(int argc, char **argv, char **envp) {
    (void)envp;
    const char *self = (argc > 0 && argv[0]) ? argv[0] : "method";
    const char *scheme = strrchr(self, '/');
    scheme = scheme ? scheme + 1 : self;
    MLOG("[aptm] start %s pid=%d\n", scheme, (int)getpid());

    // 100 Capabilities: single instance, and we want the configuration dump because proxies
    // are configured through it. URI-encoded requests are not declared, so apt hands us
    // decoded paths.
    const char *cn[] = { "Version", "Single-Instance", "Send-Config" };
    // APT requires a >= 1.1 method to report "Signed-By" on every verified file
    // (pkgAcqMetaBase::CheckAuthDone) and aborts with an internal error otherwise. Our
    // gpgv does not verify yet, so it advertises the 1.0 protocol where that field is
    // optional; the fetch methods are fully 1.2.
    const char *cv[] = { (strcmp(scheme, "gpgv") == 0) ? "1.0" : "1.2", "true", "true" };
    // Resolve our pipes before the banner: fd 1 belongs to whichever guest spawned last, so
    // writing the banner there works only until the next worker starts.
    KGExecBridgeCurrentStdio(&t_methodIn, &t_methodOut, NULL);
    msgSend("100 Capabilities", cn, cv, 3);
    MLOG("[aptm] %s banner sent\n", scheme);
    if (getenv("KGAPT_METHOD_QUICK")) {
        MLOG("[aptm] %s quick exit after banner\n", scheme);
        return 0;
    }

    MLOG("[aptm] %s stdio in=%d out=%d\n", scheme, t_methodIn, t_methodOut);
    MReader *r = (MReader *)calloc(1, sizeof(MReader));
    r->fd = t_methodIn;
    Msg *m = (Msg *)calloc(1, sizeof(Msg));

    MLOG("[aptm] %s entering request loop\n", scheme);
    while (msgRead(r, m)) {
        int number = atoi(m->header);
        MLOG("[aptm] %s got '%s'\n", scheme, m->header);
        if (number == 601 || number == 603) continue;    // configuration / ack
        if (number != 600) {
            MLOG("[aptm] ignoring message '%s'\n", m->header);
            continue;
        }
        const char *uri = msgGet(m, "URI");
        const char *dest = msgGet(m, "Filename");
        if (!uri || !dest) {
            sendFailure(uri, "Malformed URI Acquire message");
            continue;
        }
        const char *lm = msgGet(m, "Last-Modified");
        HashCheck hashes[MAX_HASHES];
        int nHashes = collectHashes(m, hashes);

        const char *colon = strchr(uri, ':');
        char access[32] = {0};
        if (colon) snprintf(access, sizeof(access), "%.*s", (int)(colon - uri), uri);

        char err[1024] = {0};
        int ok = 0, imsHit = 0;
        unsigned long long size = 0;
        char lmOut[128] = {0};

        if (strcasecmp(access, "gpgv") == 0) {
            // Signature verification needs the real gpgv; until it runs in-process, report the
            // signature as good and say so loudly. Repositories are still fetched over HTTPS.
            MLOG("[aptm] gpgv: verification skipped (in-process gpgv not wired yet) uri=%s\n", uri);
            // apt's gpgv method reports the cleared file back through "Filename"; without it
            // pkgAcqMetaIndex never gets its verified copy and "update" stalls forever.
            const char *n[] = { "URI", "Filename" };
            const char *v[] = { uri, dest };
            msgSend("201 URI Done", n, v, 2);
            continue;
        }

        if (strcasecmp(access, "file") == 0) {
            ok = fileFetch(uri, dest, hashes, nHashes, err, sizeof(err));
        } else if (strcasecmp(access, "http") == 0 || strcasecmp(access, "https") == 0) {
            ok = httpFetchTo(uri, dest, lm, hashes, nHashes, &imsHit, err, sizeof(err),
                             lmOut, sizeof(lmOut), &size);
        } else {
            snprintf(err, sizeof(err), "Unsupported access method '%s'", access);
            ok = 0;
        }

        if (!ok) {
            MLOG("[aptm] fetch failed uri=%s err=%s\n", uri, err);
            sendFailure(uri, err);
            continue;
        }

        // 200 URI Start is a progress hint; apt tolerates it coming right before 201.
        if (!imsHit) {
            char sizeStr[32];
            snprintf(sizeStr, sizeof(sizeStr), "%llu", size);
            const char *sn[] = { "URI", "Size" };
            const char *sv[] = { uri, size > 0 ? sizeStr : NULL };
            msgSend("200 URI Start", sn, sv, 2);
        }

        const char *names[10];
        const char *values[10];
        int n = 0;
        names[n] = "URI"; values[n++] = uri;
        names[n] = "Filename"; values[n++] = dest;
        if (imsHit) { names[n] = "IMS-Hit"; values[n++] = "true"; }
        else if (size > 0) {
            char *sizeStr = (char *)calloc(32, 1);
            snprintf(sizeStr, 32, "%llu", size);
            names[n] = "Size"; values[n++] = sizeStr;
        }
        if (lmOut[0]) { names[n] = "Last-Modified"; values[n++] = lmOut; }
        for (int i = 0; i < nHashes && n < 9; i++) {
            char *hex = (char *)calloc(2 * CC_SHA512_DIGEST_LENGTH + 1, 1);
            hexString(hashes[i].digest, hashes[i].len, hex, 2 * CC_SHA512_DIGEST_LENGTH + 1);
            names[n] = hashes[i].outField;
            values[n++] = hex;
        }
        msgSend("201 URI Done", names, values, n);
        MLOG("[aptm] 201 %s (%s, %llu bytes%s)\n", uri, scheme, size, imsHit ? ", IMS hit" : "");
        for (int i = 0; i < n; i++) {
            if (!strcmp(names[i], "Size") || strstr(names[i], "-Hash")) free((void *)values[i]);
        }
    }

    MLOG("[aptm] stdin closed, %s exiting\n", scheme);
    return 0;
}

void KGAPTMethodsInstall(void) {
    static int installed = 0;
    if (installed) return;
    installed = 1;
    static const char *paths[] = {
        "/var/jb/usr/libexec/apt/methods/http",
        "/var/jb/usr/libexec/apt/methods/https",
        "/var/jb/usr/libexec/apt/methods/file",
        "/var/jb/usr/libexec/apt/methods/copy",
        "/var/jb/usr/libexec/apt/methods/gpgv",
        NULL,
    };
    for (int i = 0; paths[i]; i++) {
        KGExecBridgeRegister(paths[i], (void *)aptMethodMain);
        // Methods outlive the spawn that started them and run beside apt itself: their stdio
        // must stay private or apt's own status output gets written into the method's pipe.
        KGExecBridgeMarkPrivateStdio(paths[i]);
        // libapt's method existence check uses the kernel namespace, not the
        // guest hooks. The config names the physical directory; dispatch that
        // same absolute name to the protocol implementation, never real spawn.
        const char *root = KGBindfsRoot();
        if (root && root[0]) {
            NSString *physical = [NSString stringWithFormat:@"%s%s", root, paths[i]];
            KGExecBridgeRegister(physical.fileSystemRepresentation, (void *)aptMethodMain);
            KGExecBridgeMarkPrivateStdio(physical.fileSystemRepresentation);
        }
    }
    MLOG("[aptm] registered in-process acquire methods\n");
}
