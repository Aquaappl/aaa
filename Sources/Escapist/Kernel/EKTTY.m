// Escapist — emulated terminals.
//
// A sandboxed app cannot open /dev/ptmx, so a terminal is built from two socket pairs:
//
//   terminal app ── master socket ══ kernel line discipline ══ slave socket ── shell
//
// The kernel reads keystrokes from the master side, applies the termios input rules (CR→NL,
// erase/kill in canonical mode, echo, ^C/^Z/^\ as signals to the foreground process group) and
// writes the result to the slave side; program output goes the other way with NL→CRNL. Guests
// recognise a terminal descriptor by its socket's device/inode and ask the kernel for termios,
// window size, foreground group and controlling-terminal operations (EK_OP_TTY).
#import "EKKernelInternal.h"
#import "EKPrivate.h"
#import "EKLog.h"
#include "../../Shared/EKProtocol.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/ttydefaults.h>
#include <termios.h>
#include <fcntl.h>
#include <unistd.h>
#include <os/lock.h>

@interface EKTTY : NSObject {
@public
    int ident;
    NSString *name;
    struct termios t;
    struct winsize ws;
    pid_t sid, pgrp;
    int masterK, slaveK;      // the kernel's ends
    int slaveKeep;            // a copy of the slave user end, for open("/dev/tty")
    dev_t mdev, sdev;
    ino_t mino, sino;
    NSMutableData *line;      // canonical-mode input not yet sent
    dispatch_queue_t inQ, outQ;
    dispatch_source_t inSrc, outSrc;
    os_unfair_lock lock;
    BOOL hungUp;
    int column;               // for erase handling of tabs (approximate)
}
@end

@implementation EKTTY
@end

static void EKWriteAll(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN) { usleep(2000); continue; }
            return;
        }
        p += n;
        len -= (size_t)n;
    }
}

@implementation EKTTYs {
    NSMutableDictionary<NSNumber *, EKTTY *> *_ttys;
    int _next;
}

+ (EKTTYs *)shared
{
    static EKTTYs *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [EKTTYs new]; });
    return s;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _ttys = [NSMutableDictionary dictionary];
        _next = 1;
    }
    return self;
}

#pragma mark Creating

static void EKDefaultTermios(struct termios *t)
{
    memset(t, 0, sizeof(*t));
    t->c_iflag = TTYDEF_IFLAG | IUTF8;
    t->c_oflag = TTYDEF_OFLAG;
    t->c_cflag = TTYDEF_CFLAG;
    t->c_lflag = TTYDEF_LFLAG;
    cc_t defaults[NCCS] = { 0 };
    defaults[VEOF] = CEOF; defaults[VEOL] = _POSIX_VDISABLE; defaults[VEOL2] = _POSIX_VDISABLE;
    defaults[VERASE] = CERASE; defaults[VWERASE] = CWERASE; defaults[VKILL] = CKILL;
    defaults[VREPRINT] = CREPRINT; defaults[VINTR] = CINTR; defaults[VQUIT] = CQUIT;
    defaults[VSUSP] = CSUSP; defaults[VDSUSP] = CDSUSP; defaults[VSTART] = CSTART; defaults[VSTOP] = CSTOP;
    defaults[VLNEXT] = CLNEXT; defaults[VDISCARD] = CDISCARD; defaults[VMIN] = CMIN; defaults[VTIME] = CTIME;
    defaults[VSTATUS] = CSTATUS;
    memcpy(t->c_cc, defaults, sizeof(defaults));
    t->c_ispeed = t->c_ospeed = B38400;
}

- (void)openpty:(EKRequest *)req
{
    int m[2], s[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, m) != 0) { [req fail:errno]; return; }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) != 0) { int e = errno; close(m[0]); close(m[1]); [req fail:e]; return; }
    // [0] = user end, [1] = kernel end
    for (int i = 0; i < 2; i++) {
        fcntl(m[i], F_SETFD, FD_CLOEXEC);
        fcntl(s[i], F_SETFD, FD_CLOEXEC);
        int one = 1;
        setsockopt(m[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        setsockopt(s[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
    EKTTY *tty = [EKTTY new];
    tty->ident = _next++;
    tty->name = [NSString stringWithFormat:@"/dev/ttys%03d", tty->ident];
    EKDefaultTermios(&tty->t);
    tty->ws.ws_row = 24;
    tty->ws.ws_col = 80;
    tty->masterK = m[1];
    tty->slaveK = s[1];
    tty->slaveKeep = dup(s[0]);
    fcntl(tty->slaveKeep, F_SETFD, FD_CLOEXEC);
    tty->line = [NSMutableData data];
    tty->lock = OS_UNFAIR_LOCK_INIT;
    struct stat st;
    fstat(m[0], &st); tty->mdev = st.st_dev; tty->mino = st.st_ino;
    fstat(s[0], &st); tty->sdev = st.st_dev; tty->sino = st.st_ino;
    tty->inQ = dispatch_queue_create("escapist.tty.in", DISPATCH_QUEUE_SERIAL);
    tty->outQ = dispatch_queue_create("escapist.tty.out", DISPATCH_QUEUE_SERIAL);
    _ttys[@(tty->ident)] = tty;

    __weak EKTTYs *weakSelf = self;
    tty->inSrc = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)tty->masterK, 0, tty->inQ);
    dispatch_source_set_event_handler(tty->inSrc, ^{
        uint8_t buf[4096];
        ssize_t n = read(tty->masterK, buf, sizeof(buf));
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
            [weakSelf hangUp:tty];
            return;
        }
        [weakSelf input:tty bytes:buf length:(size_t)n];
    });
    dispatch_resume(tty->inSrc);
    tty->outSrc = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)tty->slaveK, 0, tty->outQ);
    dispatch_source_set_event_handler(tty->outSrc, ^{
        uint8_t buf[8192];
        ssize_t n = read(tty->slaveK, buf, sizeof(buf));
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
            dispatch_source_cancel(tty->outSrc);
            return;
        }
        [weakSelf output:tty bytes:buf length:(size_t)n];
    });
    dispatch_resume(tty->outSrc);

    mach_port_t mp = MACH_PORT_NULL, sp = MACH_PORT_NULL;
    fileport_makeport(m[0], &mp);
    fileport_makeport(s[0], &sp);
    close(m[0]);
    close(s[0]);
    if (!MACH_PORT_VALID(mp) || !MACH_PORT_VALID(sp)) {
        [self destroy:tty];
        [req fail:EIO];
        return;
    }
    EKLog(@"tty: %@ for [%d]", tty->name, req.caller.pid);
    [req reply:@{ @"name": tty->name, @"tty": @(tty->ident) } ports:@[ @(mp), @(sp) ] disposition:MACH_MSG_TYPE_MOVE_SEND];
}

- (void)destroy:(EKTTY *)tty
{
    [_ttys removeObjectForKey:@(tty->ident)];
    if (tty->inSrc) dispatch_source_cancel(tty->inSrc);
    if (tty->outSrc) dispatch_source_cancel(tty->outSrc);
    int mk = tty->masterK, sk = tty->slaveK, keep = tty->slaveKeep;
    dispatch_async(tty->inQ, ^{ close(mk); });
    dispatch_async(tty->outQ, ^{ close(sk); if (keep >= 0) close(keep); });
}

// The terminal app closed the master: hang up the session.
- (void)hangUp:(EKTTY *)tty
{
    dispatch_source_cancel(tty->inSrc);
    EKKernel *k = EKKernel.shared;
    dispatch_async(k.queue, ^{
        if (tty->hungUp) return;
        tty->hungUp = YES;
        pid_t sid = tty->sid, pg = tty->pgrp;
        for (EKProcess *p in k.procs.allValues) {
            if ((sid && p.sid == sid) || (pg && p.pgid == pg)) {
                [k deliverSignal:SIGHUP to:p];
                [k deliverSignal:SIGCONT to:p];
            }
        }
        shutdown(tty->slaveK, SHUT_RDWR);
        [self destroy:tty];
    });
}

#pragma mark Line discipline

- (void)signal:(int)sig tty:(EKTTY *)tty
{
    EKKernel *k = EKKernel.shared;
    pid_t pg = tty->pgrp;
    dispatch_async(k.queue, ^{
        if (pg <= 0) return;
        for (EKProcess *p in [k processGroup:pg]) [k deliverSignal:sig to:p];
    });
}

// Echo one input character to the master as the terminal shows it.
static void EKEcho(EKTTY *tty, NSMutableData *echo, uint8_t c)
{
    tcflag_t l = tty->t.c_lflag;
    if (!(l & ECHO)) {
        if (c == '\n' && (l & ECHONL)) [echo appendBytes:"\r\n" length:2];
        return;
    }
    if (c == '\n') { [echo appendBytes:"\r\n" length:2]; return; }
    if ((l & ECHOCTL) && (c < 0x20 || c == 0x7f) && c != '\t') {
        uint8_t two[2] = { '^', (uint8_t)(c == 0x7f ? '?' : c + '@') };
        [echo appendBytes:two length:2];
        return;
    }
    [echo appendBytes:&c length:1];
}

// Removes the last character (a whole UTF-8 sequence) of the line; returns how many columns to erase.
static int EKEraseLast(NSMutableData *line)
{
    if (line.length == 0) return 0;
    const uint8_t *b = line.bytes;
    NSUInteger i = line.length - 1;
    while (i > 0 && (b[i] & 0xC0) == 0x80) i--;
    uint8_t first = b[i];
    [line setLength:i];
    if (first < 0x20 || first == 0x7f) return 2;
    if (first >= 0xE3) return 2;   // most CJK are double width
    return 1;
}

- (void)input:(EKTTY *)tty bytes:(const uint8_t *)bytes length:(size_t)n
{
    NSMutableData *toSlave = [NSMutableData data];
    NSMutableData *echo = [NSMutableData data];
    os_unfair_lock_lock(&tty->lock);
    struct termios t = tty->t;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = bytes[i];
        if (t.c_iflag & ISTRIP) c &= 0x7f;
        if (c == '\r') {
            if (t.c_iflag & IGNCR) continue;
            if (t.c_iflag & ICRNL) c = '\n';
        } else if (c == '\n' && (t.c_iflag & INLCR)) {
            c = '\r';
        }
        if (t.c_lflag & ISIG) {
            int sig = 0;
            if (c == t.c_cc[VINTR] && c != _POSIX_VDISABLE) sig = SIGINT;
            else if (c == t.c_cc[VQUIT] && c != _POSIX_VDISABLE) sig = SIGQUIT;
            else if (c == t.c_cc[VSUSP] && c != _POSIX_VDISABLE) sig = SIGTSTP;
            else if (c == t.c_cc[VSTATUS] && c != _POSIX_VDISABLE) sig = SIGINFO;
            if (sig) {
                if (!(t.c_lflag & NOFLSH)) [tty->line setLength:0];
                EKEcho(tty, echo, c);
                if (sig != SIGINFO) [echo appendBytes:"\r\n" length:2];
                [self signal:sig tty:tty];
                continue;
            }
        }
        if (t.c_lflag & ICANON) {
            if (c == t.c_cc[VERASE] || (c == 0x08 && t.c_cc[VERASE] == 0x7f)) {
                int cols = EKEraseLast(tty->line);
                if ((t.c_lflag & ECHO) && (t.c_lflag & ECHOE)) for (int k = 0; k < cols; k++) [echo appendBytes:"\b \b" length:3];
                continue;
            }
            if (c == t.c_cc[VWERASE] && (t.c_lflag & IEXTEN)) {
                int cols = 0;
                while (tty->line.length && ((const uint8_t *)tty->line.bytes)[tty->line.length - 1] == ' ') cols += EKEraseLast(tty->line);
                while (tty->line.length && ((const uint8_t *)tty->line.bytes)[tty->line.length - 1] != ' ') cols += EKEraseLast(tty->line);
                if (t.c_lflag & ECHO) for (int k = 0; k < cols; k++) [echo appendBytes:"\b \b" length:3];
                continue;
            }
            if (c == t.c_cc[VKILL]) {
                int cols = 0;
                while (tty->line.length) cols += EKEraseLast(tty->line);
                if (t.c_lflag & ECHO) {
                    if (t.c_lflag & ECHOKE) for (int k = 0; k < cols; k++) [echo appendBytes:"\b \b" length:3];
                    else { EKEcho(tty, echo, c); [echo appendBytes:"\r\n" length:2]; }
                }
                continue;
            }
            if (c == t.c_cc[VEOF] && c != _POSIX_VDISABLE) {
                // end of file: what is typed so far goes out; an empty line cannot be expressed on a socket
                [toSlave appendData:tty->line];
                [tty->line setLength:0];
                continue;
            }
            [tty->line appendBytes:&c length:1];
            EKEcho(tty, echo, c);
            if (c == '\n' || (c == t.c_cc[VEOL] && c != _POSIX_VDISABLE) || (c == t.c_cc[VEOL2] && c != _POSIX_VDISABLE)) {
                [toSlave appendData:tty->line];
                [tty->line setLength:0];
            }
            if (tty->line.length > 4096) {   // MAX_CANON
                [toSlave appendData:tty->line];
                [tty->line setLength:0];
            }
        } else {
            [toSlave appendBytes:&c length:1];
            EKEcho(tty, echo, c);
        }
    }
    os_unfair_lock_unlock(&tty->lock);
    if (echo.length) {
        int mk = tty->masterK;
        NSData *e = echo;
        dispatch_async(tty->outQ, ^{ EKWriteAll(mk, e.bytes, e.length); });
    }
    if (toSlave.length) EKWriteAll(tty->slaveK, toSlave.bytes, toSlave.length);
}

- (void)output:(EKTTY *)tty bytes:(const uint8_t *)bytes length:(size_t)n
{
    os_unfair_lock_lock(&tty->lock);
    tcflag_t o = tty->t.c_oflag;
    os_unfair_lock_unlock(&tty->lock);
    if (!(o & OPOST) || !(o & ONLCR)) {
        EKWriteAll(tty->masterK, bytes, n);
        return;
    }
    NSMutableData *out = [NSMutableData dataWithCapacity:n + n / 8];
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        if (bytes[i] == '\n') {
            if (i > start) [out appendBytes:bytes + start length:i - start];
            [out appendBytes:"\r\n" length:2];
            start = i + 1;
        }
    }
    if (n > start) [out appendBytes:bytes + start length:n - start];
    EKWriteAll(tty->masterK, out.bytes, out.length);
}

#pragma mark Requests

- (EKTTY *)find:(NSDictionary *)body side:(BOOL *)isMaster
{
    unsigned long long dev = [body[@"dev"] unsignedLongLongValue], ino = [body[@"ino"] unsignedLongLongValue];
    for (EKTTY *tty in _ttys.allValues) {
        if (tty->mino == ino && tty->mdev == dev) { if (isMaster) *isMaster = YES; return tty; }
        if (tty->sino == ino && tty->sdev == dev) { if (isMaster) *isMaster = NO; return tty; }
    }
    return nil;
}

- (void)handle:(EKRequest *)req
{
    NSDictionary *b = req.body;
    NSString *what = [b[@"req"] isKindOfClass:NSString.class] ? b[@"req"] : @"";
    EKProcess *caller = req.caller;
    EKKernel *k = EKKernel.shared;

    if ([what isEqualToString:@EK_TTY_CTTY]) {
        for (EKTTY *tty in _ttys.allValues) {
            if (caller && tty->sid == caller.sid && tty->sid && !tty->hungUp && tty->slaveKeep >= 0) {
                mach_port_t port = MACH_PORT_NULL;
                if (fileport_makeport(tty->slaveKeep, &port) == 0) {
                    [req reply:@{ @"name": tty->name } ports:@[ @(port) ] disposition:MACH_MSG_TYPE_MOVE_SEND];
                    return;
                }
            }
        }
        [req fail:ENXIO];
        return;
    }

    BOOL master = NO;
    EKTTY *tty = [self find:b side:&master];
    if (tty == nil) { [req fail:ENOTTY]; return; }

    if ([what isEqualToString:@EK_TTY_PROBE]) {
        [req reply:@{ @"tty": @(tty->ident), @"side": master ? @"master" : @"slave", @"name": tty->name }];
    } else if ([what isEqualToString:@EK_TTY_GETATTR]) {
        os_unfair_lock_lock(&tty->lock);
        NSData *d = [NSData dataWithBytes:&tty->t length:sizeof(tty->t)];
        os_unfair_lock_unlock(&tty->lock);
        [req reply:@{ @"termios": d }];
    } else if ([what isEqualToString:@EK_TTY_SETATTR]) {
        NSData *d = b[@"termios"];
        if (![d isKindOfClass:NSData.class] || d.length != sizeof(struct termios)) { [req fail:EINVAL]; return; }
        os_unfair_lock_lock(&tty->lock);
        BOOL wasCanon = (tty->t.c_lflag & ICANON) != 0;
        memcpy(&tty->t, d.bytes, sizeof(tty->t));
        BOOL nowCanon = (tty->t.c_lflag & ICANON) != 0;
        NSData *flush = nil;
        if (wasCanon && !nowCanon && tty->line.length) { flush = [tty->line copy]; [tty->line setLength:0]; }
        if ([b[@"when"] intValue] == TCSAFLUSH) [tty->line setLength:0], flush = nil;
        os_unfair_lock_unlock(&tty->lock);
        if (flush) {
            int sk = tty->slaveK;
            dispatch_async(tty->inQ, ^{ EKWriteAll(sk, flush.bytes, flush.length); });
        }
        [req reply:nil];
    } else if ([what isEqualToString:@EK_TTY_GETWINSZ]) {
        [req reply:@{ @"winsz": [NSData dataWithBytes:&tty->ws length:sizeof(tty->ws)] }];
    } else if ([what isEqualToString:@EK_TTY_SETWINSZ]) {
        NSData *d = b[@"winsz"];
        if (![d isKindOfClass:NSData.class] || d.length != sizeof(struct winsize)) { [req fail:EINVAL]; return; }
        struct winsize nw;
        memcpy(&nw, d.bytes, sizeof(nw));
        BOOL changed = nw.ws_row != tty->ws.ws_row || nw.ws_col != tty->ws.ws_col;
        tty->ws = nw;
        [req reply:nil];
        if (changed && tty->pgrp > 0) for (EKProcess *p in [k processGroup:tty->pgrp]) [k deliverSignal:SIGWINCH to:p];
    } else if ([what isEqualToString:@EK_TTY_GETPGRP]) {
        [req reply:@{ @"pgrp": @(tty->pgrp ?: (caller ? caller.pgid : 0)) }];
    } else if ([what isEqualToString:@EK_TTY_SETPGRP]) {
        pid_t pg = [b[@"pgrp"] intValue];
        if (pg <= 0) { [req fail:EINVAL]; return; }
        if (caller && tty->sid == 0) tty->sid = caller.sid;
        tty->pgrp = pg;
        [req reply:nil];
    } else if ([what isEqualToString:@EK_TTY_SCTTY]) {
        if (caller == nil) { [req fail:ESRCH]; return; }
        tty->sid = caller.sid;
        tty->pgrp = caller.pgid;
        EKLog(@"tty: %@ controls session %d (pgrp %d)", tty->name, tty->sid, tty->pgrp);
        [req reply:nil];
    } else if ([what isEqualToString:@EK_TTY_NOTTY]) {
        if (caller && tty->sid == caller.sid) { tty->sid = 0; tty->pgrp = 0; }
        [req reply:nil];
    } else if ([what isEqualToString:@EK_TTY_FLUSH]) {
        os_unfair_lock_lock(&tty->lock);
        [tty->line setLength:0];
        os_unfair_lock_unlock(&tty->lock);
        [req reply:nil];
    } else if ([what isEqualToString:@EK_TTY_SID]) {
        [req reply:@{ @"sid": @(tty->sid) }];
    } else {
        [req fail:ENOTTY];
    }
}

- (void)processExited:(EKProcess *)p
{
    for (EKTTY *tty in _ttys.allValues) {
        if (tty->sid == p.pid && p.sid == p.pid) {
            // the session leader is gone: the foreground group loses its terminal
            pid_t pg = tty->pgrp;
            EKKernel *k = EKKernel.shared;
            if (pg > 0) for (EKProcess *q in [k processGroup:pg]) if (q != p) [k deliverSignal:SIGHUP to:q];
            tty->sid = 0;
            tty->pgrp = 0;
        }
    }
}

- (NSString *)status
{
    __block NSMutableString *s = [NSMutableString string];
    [EKKernel.shared sync:^{
        for (EKTTY *tty in self->_ttys.allValues) {
            [s appendFormat:@"%@ sid=%d pgrp=%d %dx%d lflag=%#lx%@\n", tty->name, tty->sid, tty->pgrp, tty->ws.ws_col, tty->ws.ws_row,
                (unsigned long)tty->t.c_lflag, tty->hungUp ? @" (hung up)" : @""];
        }
    }];
    return s.length ? s : @"(none)\n";
}

@end
