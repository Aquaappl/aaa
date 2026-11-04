#include "../../Sources/Runtime/KGBootGate.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    KGBootGate gate = {0};
    KGBootGateAdvance(&gate, 1.99);
    assert(gate.decision == KGBootWaiting);
    KGBootGateAdvance(&gate, 0.02);
    assert(gate.decision == KGBootContinue);
    KGBootGatePress(&gate, 1);
    KGBootGateAdvance(&gate, 2);
    assert(gate.decision == KGBootContinue);

    gate = (KGBootGate){0};
    KGBootGateAdvance(&gate, 1.8);
    KGBootGatePress(&gate, 1);
    KGBootGateAdvance(&gate, 0.5);
    assert(gate.decision == KGBootWaiting); // hold across the startup deadline
    KGBootGateAdvance(&gate, 0.5);
    assert(gate.decision == KGBootRecovery);

    gate = (KGBootGate){0};
    KGBootGateAdvance(&gate, 1.8);
    KGBootGatePress(&gate, 1);
    KGBootGateAdvance(&gate, 0.3);
    KGBootGatePress(&gate, 0);
    assert(gate.decision == KGBootContinue); // release short hold after deadline

    gate = (KGBootGate){0};
    KGBootGatePress(&gate, 1);
    KGBootGateAdvance(&gate, 0.6);
    KGBootGatePress(&gate, 0);
    KGBootGatePress(&gate, 1);
    KGBootGateAdvance(&gate, 0.6);
    assert(gate.decision == KGBootWaiting); // separate presses never accumulate
    KGBootGateAdvance(&gate, 0.4);
    assert(gate.decision == KGBootRecovery);
    puts("PASS: startup timeout, long press, cancellation, deadline overlap, one-shot decision");
}
