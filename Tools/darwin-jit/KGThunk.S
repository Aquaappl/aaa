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

// ---------------------------------------------------------------------------
// Guest-side insertion sort, injected into guest memory and entered by
// redirecting pc from the qsort import handler. It never re-enters the host
// interpreter, so it works on the device where a nested hv_run is unsafe.
//
//   x0 = base, x1 = count, x2 = element size, x3 = comparator
//   returns to x30 like the qsort call the guest made.
// ---------------------------------------------------------------------------
    .globl _kg_guest_qsort
    .globl _kg_guest_qsort_end
    .p2align 2
_kg_guest_qsort:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    sub sp, sp, #4096
    mov x25, sp
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    cmp x21, #4096
    b.hi 9f
    cmp x20, #2
    b.lo 9f
    mov x23, #1
1:  cmp x23, x20
    b.hs 9f
    madd x8, x23, x21, x19
    mov x9, x25
    mov x26, x21
2:  cbz x26, 3f
    ldrb w11, [x8], #1
    strb w11, [x9], #1
    sub x26, x26, #1
    b 2b
3:  mov x24, x23
4:  cbz x24, 8f
    sub x8, x24, #1
    madd x8, x8, x21, x19
    mov x0, x8
    mov x1, x25
    blr x22
    cmp w0, #0
    b.le 8f
    sub x8, x24, #1
    madd x8, x8, x21, x19
    madd x9, x24, x21, x19
    mov x26, x21
5:  cbz x26, 6f
    ldrb w11, [x8], #1
    strb w11, [x9], #1
    sub x26, x26, #1
    b 5b
6:  sub x24, x24, #1
    b 4b
8:  madd x9, x24, x21, x19
    mov x8, x25
    mov x26, x21
7:  cbz x26, 10f
    ldrb w11, [x8], #1
    strb w11, [x9], #1
    sub x26, x26, #1
    b 7b
10: add x23, x23, #1
    b 1b
9:  add sp, sp, #4096
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ldp x29, x30, [sp], #16
    ret
_kg_guest_qsort_end:
