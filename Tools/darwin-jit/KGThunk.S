// Host-call thunk for the Darwin user-mode runtime.
//
// Guest varargs live on the guest stack (Apple's arm64 ABI passes all variadic
// arguments on the stack), but a C call into host libSystem would read the host
// stack. Copy a fixed window of the guest stack to the outgoing-argument area
// and then branch to the host function.
//
//   x0..x7 : function arguments (set by the caller)
//   g_kg_call_fn  : host function
//   g_kg_call_x8  : indirect-result register
//   g_kg_call_sp  : guest SP at the call site
//
// The copied window is also where a non-variadic call with more than eight
// arguments expects its tail arguments.

#define KG_CALL_WINDOW 512

    .text
    .p2align 2
    .globl _kg_host_call_stacked
_kg_host_call_stacked:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    sub sp, sp, #(KG_CALL_WINDOW + 16)

    adrp x9, _g_kg_call_sp@PAGE
    add x9, x9, _g_kg_call_sp@PAGEOFF
    ldr x9, [x9]
    mov x10, sp
    add x11, x10, #KG_CALL_WINDOW
1:
    ldr x12, [x9], #8
    str x12, [x10], #8
    cmp x10, x11
    b.lo 1b

    adrp x16, _g_kg_call_x8@PAGE
    add x16, x16, _g_kg_call_x8@PAGEOFF
    ldr x8, [x16]
    adrp x16, _g_kg_call_fn@PAGE
    add x16, x16, _g_kg_call_fn@PAGEOFF
    ldr x16, [x16]
    blr x16

    mov sp, x29
    ldp x29, x30, [sp], #16
    ret
