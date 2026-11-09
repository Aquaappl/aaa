# Darwin JIT runtime — P0/P1 notes

Status: bring-up. Nothing in this document is integrated into the
Sileo/APT/SSH paths, and no general fork or unmodified-Procursus claim is made.

## Why

The current in-process bridge (`KGExecBridge`) runs Darwin tools as dylib
copies in a shared process. That works for basic dpkg operations, but apt's
`fork`/`exec` of methods, Sileo's guarded status fd, and EOF/wait semantics do
not survive the shared fd table. A JIT user-mode runtime is the long-term
replacement: guest code executes under a user-space CPU/MMU, so the guest can
own its process table, fd table, fork/exec, wait and signals without host
`fork`.

## JIT supply (what already exists)

`Sources/App/main.m` contains two probes:

- `sbh_jit_test()` — `mmap(PROT_READ|WRITE|EXEC, MAP_JIT)` and
  `mach_vm_allocate(VM_FLAGS_MAP_JIT)`, then calls generated
  `mov w0,#42; ret`. This only succeeds while the process is `CS_DEBUGGED`.
- `sbh_jit26_test()` — the iOS 26/27 debugger protocol:
  - `brk #0xf00d` with `x16 = 1` asks an attached debugger
    (StikDebug / StikJIT) to allocate an executable region.
  - `x16 = 3` asks the debugger to copy code into the blessed RX pages.
  - `x16 = 0` detaches.
  - `sbh_wait_csdebugged()` polls `csops(CS_OPS_STATUS)` for `CS_DEBUGGED`.

Important properties from Henge's iOS implementation:

- iOS 27 enforces TXM: no RWX and no `mprotect(..., PROT_EXEC)`.
- Executable memory is granted by an attached debugger, once. A second
  allocation after detach is not serviced and an unserviced `brk` is a fatal
  SIGTRAP.
- The usual shape is an RX mapping plus a writable alias of the same physical
  pages (`vm_remap`), with code emitted through the RW alias and executed
  through the RX alias.
- The app should install SIGTRAP/SIGBUS guards so an unserviced trap degrades
  to a NULL mapping instead of killing the process.
- The region must be sized up front; it cannot grow.

KAGURA already has the `brk #0xf00d` sequences and a CS_DEBUGGED wait, so P1
does not need a new JIT supply mechanism. It needs to request a larger region
and keep the RX/RW pair.

## Henge (reference core)

- URL: https://github.com/Leviidev/Henge
- Pinned commit: `b537dbb918c3220a1886cf25d1725ffa218f885e`
- License: GPL-2.0-or-later (README badge and `LICENSE`). A combined binary
  with KAGURA (AGPL-3.0) must be distributed as GPL/AGPL-compatible with
  source and notices. Henge is fetched, not vendored.
- Reusable parts:
  - `core/cpu.h` — guest register/state layout.
  - `core/classify.c`, `operands.c`, `translate.c` — arm64 decode/emit.
  - `core/dispatch.c`, `mmu.c`, `memop.c` — block execution, guest memory, TLB.
  - `core/exception.c` — SVC/BRK/abort delivery. This is full-system (takes
    exceptions to EL1); a user-mode runtime replaces the SVC path with a host
    syscall boundary.
  - `host/jit_region.c` — MAP_JIT on macOS, and the iOS RX/RW split shape
    (`hv_jit_region_attach`).
- Not used: devices, GIC, timer, PCI, virtio, Metal, simulator runtime,
  launchd compatibility, full-system exception/EL1 boot.

Local validation on macOS:

```sh
make build/test_jit build/test_exc
./build/test_jit   # 52 checks, 0 failures
./build/test_exc
```

## P1 harness (this repository)

`Tools/darwin-jit/` builds a standalone harness:

```sh
cd Tools/darwin-jit
./fetch-henge.sh
make
./build/harness
```

Output:

```text
[jit] step=0 ... x16=4
hello
[sys] write(fd=1, len=6) -> 6
[jit] step=1 ... x16=1
[sys] exit(0)
```

What it proves:

1. Henge's core builds and JIT-executes arm64 guest code.
2. The host can observe a guest SVC stop (`stop_pc`) before the guest takes an
   EL1 exception.
3. A host Darwin syscall shim (`write`, `exit`) can service the SVC, update
   guest registers, resume at `pc + 4`, and terminate on `exit`.

What it does not prove:

- iOS JIT allocation. The harness currently uses `hv_machine_init()` (the
  macOS MAP_JIT path). The iOS path must use `hv_machine_init_jit()` with a
  debugger-granted RX region and a writable alias.
- Mach-O loading, dyld fixups, TLS, libSystem/Pthread shims.
- fork/exec, fd table, pipes, signals, process groups.
- Anything about Sileo, apt or dpkg.

## iOS probe (P1)

`Tools/darwin-jit/build-ios-lib.sh` builds `libKGDarwinJIT.a` for the app:

- Henge core + `host/jit_region.c` + `host/enter.S` + `host/disk.c`
- `Tools/darwin-jit/brk_ios.S` — StikJIT `brk #0xf00d` / `brk #0x69` sequences
- `Tools/darwin-jit/KGDarwinJITProbe.c` — trap guard, debugger RX request,
  `vm_remap` RW alias, `hv_machine_init_jit`, and the same write/exit guest

`project.yml` runs the script as a pre-build phase and links
`-lKGDarwinJIT`. Henge is fetched, not vendored; if the fetch or compile fails,
the script emits a stub so a normal KAGURA build still links.

`Sources/App/main.m` calls `KGDarwinJITProbeRun()` when the process is already
`CS_DEBUGGED` or `KAGURA_DARWIN_JIT_PROBE=1` is set. The result and allocation
details go to `$TMPDIR/kagura-darwin-jit.txt`.

This is the part that needs StikJIT attached. On a normal (non-debugged) launch
the probe is skipped; with `KAGURA_DARWIN_JIT_PROBE=1` but no debugger, the
trap guard makes the `brk` return 0 and the report says `result=no-jit`.

## Next milestones

1. **iOS JIT region**: request a large region through the existing
   `brk #0xf00d` protocol, create the RW alias with `vm_remap`, and run the
   same guest harness with `hv_machine_init_jit(rx, rw, size)`.
2. **Mach-O loader**: map a tiny Darwin arm64 executable, apply chained
   fixups, set up stack/TLS, and enter `main`.
3. **Syscall boundary**: BSD syscall table for file/stat/mmap/pipe/poll/
   socket/exit; return Darwin errno in x0.
4. **Process VM**: guest process table, fd table with real host pipes, COW
   guest memory for fork, exec image replacement, wait/status.
5. **Broker integration**: pass Sileo's status/progress fds to the runtime
   using the already-proven App Group XPC fd transfer.
6. Only then evaluate replacing the in-process apt path.

## Licensing

- Henge: GPL-2.0-or-later. The harness links it, so the combined harness is a
  GPL work. `third_party/` is git-ignored and fetched by
  `fetch-henge.sh`; the repository keeps the fetch script and the pinned SHA.
- Procursus apt/dpkg/Sileo: GPL-family sources; source-offer obligations apply
  when distributing binaries.
- XNU: APSL 2.0; not linked. Use as a specification only unless a licensing
  review says otherwise.
