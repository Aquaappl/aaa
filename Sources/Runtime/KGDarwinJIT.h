#ifndef KGDarwinJIT_h
#define KGDarwinJIT_h

// P1 iOS bring-up probe. Returns 0 when the StikJIT dual mapping was created
// and the guest write/exit program completed; -1 otherwise. Writes details to
// $TMPDIR/kagura-darwin-jit.txt.
int KGDarwinJITProbeRun(void);

#endif /* KGDarwinJIT_h */
