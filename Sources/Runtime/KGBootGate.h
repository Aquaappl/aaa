#pragma once

// Pure state machine; elapsed time counts foreground display time only.
typedef enum { KGBootWaiting, KGBootContinue, KGBootRecovery } KGBootDecision;
typedef struct {
    double elapsed;
    double held;
    int pressing;
    KGBootDecision decision;
} KGBootGate;

static inline void KGBootGateAdvance(KGBootGate *gate, double seconds) {
    if (gate->decision != KGBootWaiting || seconds < 0) return;
    gate->elapsed += seconds;
    if (gate->pressing) {
        gate->held += seconds;
        if (gate->held >= 1.0) gate->decision = KGBootRecovery;
    } else if (gate->elapsed >= 2.0) {
        gate->decision = KGBootContinue;
    }
}

static inline void KGBootGatePress(KGBootGate *gate, int pressing) {
    if (gate->decision != KGBootWaiting) return;
    gate->pressing = pressing;
    gate->held = 0;
    KGBootGateAdvance(gate, 0);
}
