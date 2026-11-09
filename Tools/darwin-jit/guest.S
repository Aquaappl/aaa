// Darwin arm64 user-mode bring-up program.
//
// The syscall ABI is the Darwin one: x16 = syscall number, x0..x5 = args,
// svc #0x80. The harness stops at the SVC labels, emulates write/exit on the
// host, and resumes. The branch before each SVC makes it the first instruction
// of a translated block so Henge's stop_pc can catch it.
    .text
    .p2align 2
    .globl _kg_entry
    .globl _kg_svc_write
    .globl _kg_svc_exit
    .globl _kg_message
_kg_entry:
    mov x0, #1                  // STDOUT_FILENO
    adr x1, _kg_message
    mov x2, #6                  // "hello\n"
    mov x16, #4                 // Darwin write
    b _kg_svc_write
_kg_svc_write:
    svc #0x80
    mov x0, #0
    mov x16, #1                 // Darwin exit
    b _kg_svc_exit
_kg_svc_exit:
    svc #0x80
    b _kg_entry                 // unreachable: the harness stops on exit
_kg_message:
    .ascii "hello\n"
