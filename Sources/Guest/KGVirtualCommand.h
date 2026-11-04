#ifndef KGVirtualCommand_h
#define KGVirtualCommand_h

#include "KGVirtualSession.h"

// Run a restrictive command line on a virtual session: whitespace tokens with
// single/double quoting and '|' pipelines ONLY. Anything shell-like beyond
// that (redirection, control operators, globs, substitutions, assignments,
// escapes outside quotes) is refused with EINVAL so the caller can fall back
// to a real shell; nothing in the refused line is executed. Commands must be
// resolvable session-capable mains (ENOENT/ENOTSUP otherwise, nothing runs).
// inFd/outFd/errFd are BORROWED for the duration of the call and bound to the
// session's fd 0/1/2; pipeline boundaries rewire stage stdin/stdout on top.
// On success returns 0 with a waitpid-style *exitStatus. On refusal/error
// returns -1 with errno set and the session table unwound (borrowed fds are
// never closed here).
int KGVirtualCommandRun(KGVirtualSession *session, const char *commandLine,
                        int inFd, int outFd, int errFd, int *exitStatus);

#endif
