// Escapist — register context save/restore for the fork() emulation (arm64).
//
//   int  ek_ctx_save(ek_ctx_t *ctx);            returns 0, and again `value` from ek_ctx_restore
//   void ek_ctx_restore(ek_ctx_t *ctx, int value) __attribute__((noreturn));
//   void ek_call_on_stack(void *top, void (*fn)(void *), void *arg) __attribute__((noreturn));
//
// ek_ctx_t: x19..x28, fp, lr, sp, d8..d15  (23 × 8 bytes). No signal mask, no pointer
// authentication games: the emulation restores the exact stack the context was saved on.
#if defined(__arm64__)
    .text
    .align 2
    .globl _ek_ctx_save
_ek_ctx_save:
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9,       [x0, #96]
    stp d8,  d9,  [x0, #104]
    stp d10, d11, [x0, #120]
    stp d12, d13, [x0, #136]
    stp d14, d15, [x0, #152]
    mov x0, #0
    ret

    .globl _ek_ctx_restore
_ek_ctx_restore:
    ldp x19, x20, [x0, #0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    ldr x9,       [x0, #96]
    mov sp, x9
    ldp d8,  d9,  [x0, #104]
    ldp d10, d11, [x0, #120]
    ldp d12, d13, [x0, #136]
    ldp d14, d15, [x0, #152]
    mov x0, x1
    cbnz x0, 1f
    mov x0, #1
1:  ret

// Raw system calls for the pipe pump thread, which has no thread-local storage (so no errno):
// they return the result, or -errno.
    .globl _ek_raw_write
_ek_raw_write:
    mov x16, #4          // SYS_write
    svc #0x80
    b.cc 1f
    neg x0, x0
1:  ret

    .globl _ek_raw_read
_ek_raw_read:
    mov x16, #3          // SYS_read
    svc #0x80
    b.cc 1f
    neg x0, x0
1:  ret

    .globl _ek_raw_close
_ek_raw_close:
    mov x16, #6          // SYS_close
    svc #0x80
    b.cc 1f
    neg x0, x0
1:  ret

    .globl _ek_raw_semaphore_wait
_ek_raw_semaphore_wait:
    mov x16, #-36        // semaphore_wait_trap
    svc #0x80
    ret

    .globl _ek_call_on_stack
_ek_call_on_stack:
    and x0, x0, #~15
    mov sp, x0
    mov x29, #0
    mov x30, #0
    mov x0, x2
    br  x1
#endif
