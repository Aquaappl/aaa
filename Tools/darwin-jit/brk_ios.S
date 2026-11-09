// StikJIT / BreakpointJIT trap sequences. These are the entire protocol
// channel; they are compiled as assembly so the compiler cannot alter them.
//
//   brk #0xf00d, x16=1  -> prepare an executable region (x0=addr, x1=len)
//   brk #0xf00d, x16=0  -> detach
//   brk #0x69           -> attach probe (StikJIT writes 0xE0000069 into x0)
//
// An unserviced brk raises SIGTRAP; the C-side handler steps over it and
// reports failure, so a missing debugger never kills the app.
#if defined(__aarch64__) || defined(__arm64__)
    .section __TEXT,__text,regular,pure_instructions
    .globl _kg_brk_prepare
    .p2align 2
_kg_brk_prepare:
    mov x16, #1
    brk #0xf00d
    ret

    .globl _kg_brk_detach
    .p2align 2
_kg_brk_detach:
    mov x16, #0
    brk #0xf00d
    ret

    .globl _kg_brk_probe
    .p2align 2
_kg_brk_probe:
    brk #0x69
    ret
#endif
