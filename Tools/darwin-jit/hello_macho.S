// Freestanding Darwin arm64 executable used by the Mach-O loader test. It has
// no imports: write("hello\n") and exit(0) are direct svc #0x80 calls.
    .text
    .p2align 2
    .globl _start
_start:
    mov x0, #1
    adr x1, msg
    mov x2, #6
    mov x16, #4
    svc #0x80
    mov x0, #0
    mov x16, #1
    svc #0x80
msg:
    .ascii "hello\n"
