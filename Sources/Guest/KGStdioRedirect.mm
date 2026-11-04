//
//  KGStdioRedirect.mm
//  KAGURA
//
//  apt writes through std::cout/std::cerr (libc++), which reaches the kernel via
//  libc++-internal write() calls that no symbol hook can see. Swapping the
//  stream buffers for session-aware ones captures that output without apt's
//  source, and without touching the process-global fd 1/2.
//
#import <Foundation/Foundation.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <iostream>
#include <streambuf>

// C++ translation unit: the session API is C.
extern "C" {
#include "KGVirtualSession.h"
}

namespace {

class SessionStreamBuffer : public std::streambuf {
public:
    explicit SessionStreamBuffer(int fd) : fd_(fd) {}
protected:
    int overflow(int c) override {
        if (c == EOF) return 0;
        char byte = static_cast<char>(c);
        return writeAll(&byte, 1) ? c : EOF;
    }
    std::streamsize xsputn(const char *data, std::streamsize length) override {
        if (length <= 0) return 0;
        return writeAll(data, static_cast<size_t>(length)) ? length : 0;
    }
private:
    bool writeAll(const char *data, size_t length) {
        size_t offset = 0;
        while (offset < length) {
            ssize_t written = KGVirtualSessionTLSIsActive()
                ? KGVirtualSessionTLSWrite(fd_, data + offset, length - offset)
                : ::write(fd_, data + offset, length - offset);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) return false;
            offset += static_cast<size_t>(written);
        }
        return true;
    }
    int fd_;
};

SessionStreamBuffer *g_out, *g_err;
std::streambuf *g_savedOut, *g_savedErr;
pthread_mutex_t g_aptLock = PTHREAD_MUTEX_INITIALIZER;

} // namespace

extern "C" {

// Serializes libapt's shared globals (config, caches, error stack). apt is
// inherently serialized by its own archive locks; this keeps one in-process
// invocation from observing another's half-initialized state.
int KGAptRunLock(void) { return pthread_mutex_lock(&g_aptLock); }
void KGAptRunUnlock(void) { pthread_mutex_unlock(&g_aptLock); }

// Redirect std::cout/std::cerr through the calling session's fd 1/2.
int KGStdioRedirectBegin(void) {
    if (g_out) return 0;
    g_out = new SessionStreamBuffer(1);
    g_err = new SessionStreamBuffer(2);
    g_savedOut = std::cout.rdbuf(g_out);
    g_savedErr = std::cerr.rdbuf(g_err);
    return 0;
}

void KGStdioRedirectEnd(void) {
    if (!g_out) return;
    std::cout.flush();
    std::cerr.flush();
    std::cout.rdbuf(g_savedOut);
    std::cerr.rdbuf(g_savedErr);
    delete g_out; g_out = nullptr;
    delete g_err; g_err = nullptr;
    g_savedOut = g_savedErr = nullptr;
}

// True while a redirect is installed (diagnostics).
int KGStdioRedirectActive(void) { return g_out != nullptr; }

} // extern "C"
