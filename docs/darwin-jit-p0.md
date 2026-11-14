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

## Verified on device (2026-11-10)

Environment: iOS 27.0.1, iPhone 16e, free Apple Developer team, StikJIT
embedded in KAGURA, on-device pairing, LocalDevVPN connected.

Setup log (`tmp/kagura-jit-setup.txt`):

```text
launching helper prepare pairing=501 script=13120
helper prepare started pid=7503
prepare ready
launching helper enable pairing=501 script=13120
helper enable started pid=7505
CS_DEBUGGED after 477 polls cs=32003005
probe result=0
```

JIT probe (`tmp/kagura-darwin-jit.txt`):

```text
start pid=7484 cs=32003005 debugged=1
prepare request=4194304 rx=0x1102bc000
dual mapping rx=0x1102bc000 rw=0x110708000 size=4194304 diff=-4505600
selftest result=42 (expect 42)
run step=0 reason=7 pc=104c58be0 x16=4 x0=1
write fd=1 len=6 -> 6
run step=1 reason=7 pc=104c58bf0 x16=1 x0=0
exit status=0
result=ok
```

This confirms, on the target device:

- on-device pairing through Settings > Developer Mode > Pair with KAGURA,
- StikJIT prepare (LocalDevVPN + Developer Disk Image) and attach,
- a 4 MiB debugger-granted RX region with a `vm_remap` RW alias,
- Henge translating and executing the arm64 guest,
- the host SVC boundary servicing `write` (6 bytes) and `exit`,
- detach after the probe.

It does not yet prove Mach-O loading, fd tables, fork/exec or any Sileo/APT
integration.

## Mach-O loader (P2)

`Tools/darwin-jit/KGMachO.c` maps a Darwin arm64 executable into Henge guest
RAM (identity PA=VA), copies its segments, applies internal rebases, and starts
at EL0.

Supported:

- `MH_EXECUTE`, arm64, 64-bit
- `LC_SEGMENT_64`, `LC_MAIN`, `LC_UNIXTHREAD` (ARM_THREAD_STATE64)
- `LC_SYMTAB` fallback (`_main` / `_start`)
- `LC_DYLD_INFO_ONLY` rebase opcodes
- `LC_DYLD_CHAINED_FIXUPS` rebases and binds (`PTR_64`, `PTR_64_OFFSET`)
- `LC_DYLD_INFO_ONLY` bind and lazy-bind streams (lazy resolves eagerly)
- imports `write`, `read`, `open`, `close`, `exit`, `_exit`, `getpid`

Imports become guest trampolines (`movz x16,#nr; svc #0x80; ret`) in a dedicated
guest page. A chained or classic bind slot points at the trampoline instead of a
host libc address, because a branch into host text would be translated as guest
code by Henge. `dyld_stub_binder` is left unbound: binds are already resolved.

Imports that are not in the syscall table are dispatched to host libSystem:

- `dlsym(RTLD_DEFAULT, name)` after dropping the Mach-O underscore.
- Code vs data is decided by the host image's segments; data symbols get a
  guest proxy slot holding the host value (`__stdoutp`, `_environ`, ...).
- `malloc`/`calloc`/`realloc`/`free`/`strdup` are served from a 32 MB guest
  heap, because a host heap pointer is not guest memory.
- Host-call trampolines use `svc #0x81` and a table index in x16.
- `KGThunk.S` copies 512 bytes above the guest SP to the host stack, so Apple's
  stack-based variadic arguments (and calls with more than eight arguments)
  reach libSystem.
- `__error` returns a guest errno slot; `getenv`/`strerror`/`strsignal`/
  `setlocale`/`basename`/`dirname` results are copied into the guest heap.
- `abort` halts the guest instead of killing the KAGURA process.

Not yet: callbacks into guest code (qsort comparators, atexit), host pointers
that the guest dereferences from other functions, bind addends, weak binds,
arm64e authenticated pointers, dyld shared cache, constructors, TLS, ObjC.

Henge gets a small patch (`patches/henge-user-svc.patch`): an SVC from EL0 is
offered to `hv_user_svc_hook` before the EL1 exception path. Without it a
user-mode guest faults at the first syscall.

Host verification:

```sh
cd Tools/darwin-jit
./fetch-henge.sh
make macho
# hello
# run reason=7 halted=1 pc=... x0=0
```

Device verification on 2026-11-10 (same StikJIT session as above), with a
freestanding arm64 Mach-O at `Documents/StikJIT/probe.macho`:

```text
macho=/private/var/mobile/Containers/Data/Application/.../Documents/StikJIT/probe.macho
macho: run reason=7 halted=1 pc=10815c020 x0=0 path=...
result=ok
```

The guest printed `hello` through the `write` syscall and exited 0. This
verifies the loader, EL0 entry, rebase-free entry, and the syscall boundary on
the device.

`make macho` also runs two libSystem-linked programs, so chained binds and
classic bind/lazy-bind streams are covered on the host:

```text
./build/hello_dyn.macho      -> hello dyn / halted=1 x0=0
./build/hello_classic.macho  -> hello dyn / halted=1 x0=0
./build/hello_libc.macho     -> libc 42 works / first / second / argc=1 ...
```

Device verification of the import path (2026-11-10, same session) with an
iOS arm64 libSystem-linked binary at `Documents/StikJIT/probe.macho`:

```text
svc #128 nr=4 x0=1 x1=10959804c x2=10
svc #128 nr=1 x0=0 x1=10959804c x2=10
macho: run reason=7 halted=1 pc=1095a4008 x0=0 path=...
result=ok
```

`_write` and `__exit` arrived as chained binds, ran through guest trampolines,
and the process exited 0.

Device verification of the libc shim (2026-11-10, same session) with an
iOS arm64 binary that mallocs, formats with `snprintf`, writes a file, reads it
back and prints argv (`Tools/darwin-jit/hello_device.c`):

```text
host _getenv x0=4423058128 ...
host ___snprintf_chk x0=4562808192 x1=200 x2=0
host _fopen ...
host _malloc x0=64 ...
host _fputs ...
host _free ...
host _fclose ...
svc #128 nr=1 x0=0
macho: run reason=7 halted=1 pc=107a34074 x0=0 path=...
result=ok
```

The guest wrote `libc 42 works` and `second line` to
`Documents/kagura-guest-libc.txt`, copied back and byte-identical. This is the
first dynamically linked Darwin binary with real libc imports to run under the
runtime on device. A Procursus binary still needs callbacks, constructors and
TLS, and a much wider data-symbol story.

## Real Procursus binaries (P3)

The loader now takes `argc`/`argv` and passes them to the guest in x0/x1 with
the vectors above the initial SP.

The libc shim grew enough to run unmodified Procursus tools from
`Documents/bindfs/var/jb/usr/bin`:

- `dlsym` after dropping `_` and `$DARWIN_EXTSN`.
- Host-call thunk with a 512-byte guest stack window (Apple passes variadic
  arguments on the stack).
- 64 MB guest heap for `malloc`/`calloc`/`realloc`/`free`/`strdup`.
- Data proxies copied into the guest heap from the host symbol's segment.
- FILE proxies: guest copies of the host `FILE`, mirrored before and after
  every stdio call, with `setvbuf` pointing at guest memory so gnulib's
  direct `_p` writes work.
- `__error` returns a guest errno slot; getopt's `optarg`/`optind` are mirrored
  around each call; `getenv`/`strerror`/`setlocale` results are copied.
- libintl msgid stubs, `atexit`/`__cxa_atexit`/`__chkstk_darwin` no-ops,
  `abort`/`__stack_chk_fail` halt the guest.

Host results (2026-11-10, macOS harness, against the device's Procursus tree):

```text
echo --version    -> echo (GNU coreutils) 9.5        exit 0
cat --version     -> cat (GNU coreutils) 9.5         exit 0
head --version    -> head (GNU coreutils) 9.5        exit 0
tr --version      -> tr (GNU coreutils) 9.5          exit 0
uname --version   -> uname (GNU coreutils) 9.5       exit 0
... 15 of 17 coreutils tested
cat fruit.txt     -> correct contents, exit 0
head -1 fruit.txt -> "banana", exit 0
tr a-z A-Z        -> correct uppercase, exit 0
basename /a/b/c   -> "c", exit 0
```

Still failing on the host: `sort` (links libcrypto, dependent dylibs are not
loaded), `sed`, `uniq`, `cut`, `date` (guest faults after partial output), and
`whoami`/`id` (`getpwuid` returns a host `struct passwd` the guest reads).
Callbacks, constructors, TLS and dependent dylibs remain unimplemented.

A deeper limit shows up in `cut`: gnulib's `rpl_fseeko` calls the `_seek`
callback stored in the FILE, which is a host libSystem pointer, and branching
there aborts. FILE-internal callbacks need guest trampolines inside the proxy
structure before such tools can run.

Device verification (2026-11-10) with the real `/usr/bin/touch` from the
container's Procursus tree copied to `Documents/StikJIT/probe.macho`, run with
`KAGURA_JIT_ENABLE=1` and `KAGURA_JIT_ARGS="$HOME/Documents/StikJIT/touched.txt"`
(`$HOME` expands to the app container):

```text
host _libintl_setlocale x0=0 x1=...
host _atexit ...
host _getenv x0=... x1=...
host _dup2 ...
host _futimens ...
macho: run reason=7 halted=1 pc=105cc4440 x0=0 path=...
result=ok
```

`Documents/StikJIT/touched.txt` was created (0 bytes, 10:38) and the process
exited 0. That is an unmodified Procursus binary with real libc imports doing
real filesystem work under the runtime on device.

## Dependent dylibs (P4)

The loader now keeps a registry of guest images and recursively loads
`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB` and
`LC_LAZY_LOAD_DYLIB`:

- `@rpath/...` is searched against the loading image's `LC_RPATH` entries and
  `<root>/usr/lib`, `<root>/usr/local/lib`, `<root>/lib`. An rpath of
  `/var/jb/usr/lib` maps to `<root>/usr/lib` where `<root>` is
  `$KAGURA_GUEST_ROOT` or `$HOME/Documents/bindfs/var/jb`.
- Absolute `/usr/lib/...`, `/System/...` and `/Library/...` are device
  libraries: they are not mapped, and are `dlopen`ed on demand so `dlsym`
  sees their symbols.
- Each guest image records its exported `LC_SYMTAB` symbols. Binds honour the
  two-level namespace ordinal first (guest image -> direct address, host
  library -> host import trampoline), then fall back to a flat guest lookup
  and finally the host.
- Classic bind streams track `SET_DYLIB_ORDINAL_*`; chained imports read
  `lib_ordinal` from the import entry.
- Henge's `HV_MAX_RAM` is raised from 8 to 32 (`patches/henge-max-ram.patch`)
  because every image, the import pages, the heap and the stack take a region.

Results (host harness, Procursus tree copied to a test root with
`KAGURA_GUEST_ROOT`):

```text
sort: loads sort + libiosexec + libintl + libcrypto (4 images)
dpkg --version             -> Debian 'dpkg' ... 1.22.6 (iphoneos-arm64), exit 0
dpkg --print-architecture  -> iphoneos-arm64, exit 0
dpkg --compare-versions 1:2.0-1 lt 1:2.1-1 -> exit 0
```

Device verification (2026-11-10): the real `/usr/bin/dpkg` copied to
`Documents/StikJIT/probe.macho` ran with `KAGURA_JIT_ARGS=--version`, resolved
its `@rpath` libraries from the container tree, and exited 0:

```text
arg[1]=--version
host _CFPreferencesCopyAppValue ...
macho: run reason=7 halted=1 pc=10a2d0f98 x0=0 path=...
result=ok
```

`CFPreferencesCopyAppValue` is stubbed to "no value": without it CoreFoundation
waits on cfprefsd during locale setup and the JIT-debugged process hangs.

Still missing for real package work: absolute guest paths such as
`/var/jb/Library/dpkg` are passed to host libc unchanged, so they do not resolve
into the container. A path-translation layer at the libc boundary is the next
step, followed by `fork`/`exec` for maintainer scripts.

## Guest paths, callbacks and the dpkg database (P5)

Path mapping and two runtime capabilities landed together:

- **Guest paths**: `/var/jb/...` is rewritten to `<root>/...` for the path-taking
  imports (`open`, `openat`, `fopen`, `stat`, `lstat`, `fstatat`, `access`,
  `unlink`, `mkdir`, `rename`, `chmod`, `chown`, `readlink`, `symlink`,
  `opendir`, `realpath`, `utimensat`, ...). `getcwd` reports the guest view
  again. `<root>` is `$KAGURA_GUEST_ROOT` or `$HOME/Documents/bindfs/var/jb`.
- **`open`/`read`/`write`/`close` now go through host libc** instead of the raw
  syscall vector, so they get the same path translation and FILE rules. Only
  `exit` remains a raw syscall.
- **FILE sync is a word-wise merge**: copying the whole guest structure back to
  the host rewound `_p`/`_w` after buffered output and silently discarded it.
- **Guest callbacks**: `hv_run_nested` (Henge patch) re-enters the interpreter
  from a host call. `qsort` is implemented with a bottom-up merge sort in guest
  memory and calls the guest comparator through it, so sorted output works.
  The HvCpu state is saved and restored around each callback.

Results (host harness against a copy of the device database):

```text
dpkg-query --status dpkg  -> Package: dpkg ... Status: install ok installed
dpkg-query --show dpkg    -> dpkg	1.22.6
dpkg-query --list         -> 74 installed packages (matches Status: install ok installed)
dpkg-query --listfiles bash -> /var/jb/... tree
dpkg-query --search /var/jb/usr/bin/bash -> bash: /var/jb/usr/bin/bash
```

Not yet: `dpkg` itself execs `dpkg-query`, so `dpkg -l` needs `exec` support;
`--unpack` and `--configure` need `fork`/`exec` for maintainer scripts.

## exec, fork and fakeroot (P6)

- **exec**: `execv`/`execvp`/`execve` and libiosexec's `_ie_exec*` wrappers are
  resolved by the runtime, not by libiosexec. The request is recorded and the
  current run stops; the top-level runner reloads the new image with
  `KGMachOLoad` and continues. `dpkg -l`/`-s`/`-L` work because `dpkg` execs
  `dpkg-query` this way.
- **PATH**: `getenv("PATH")` returns a guest PATH
  (`<root>/usr/bin:<root>/bin:...`) so libiosexec resolves programs inside the
  container instead of the host.
- **fork** (opt-in, `KAGURA_GUEST_FORK=1`): the child is a host fork, finishes
  its guest program, and exits with the guest status. Off by default because
  forking the KAGURA app copies its UI threads.
- **fakeroot**: `getuid`/`geteuid`/`getgid`/`getegid` report 0, `set*id` are
  no-ops. `chown`/`lchown`/`fchownat` record the requested ids in
  `<root>/Library/KAGURA/ownership.tsv` and return success; `stat`/`lstat`/
  `fstatat` overlay `st_uid`/`st_gid` from that store. A test binary printed
  `uid=0 gid=0 euid=0` after `chown(path, 0, 0)`.

`dpkg --unpack` now passes the superuser check and forks `dpkg-split`,
`dpkg-deb` and `tar` as guest binaries. Guest **`setjmp`/`longjmp`** are
implemented in the runtime: the saved state lives in host memory keyed by the
guest `jmp_buf` address (the host implementations would save our C frame), and
`longjmp` restores x19-x30/SP/v8-v15 and resumes at the saved return address
with the new value in x0. A test printed `longjmp value=7`.

Completing `--unpack` still needs the real guest `tar`/`bash` (the test root
had stubs) and validation of the pipe/exit-status path for forked children.

## Package unpack (P7)

`dpkg --unpack` and `dpkg --purge` now complete on the host against a copy of
the device database. What made it work:

- **Virtual cwd**: `chdir` updates a guest cwd (no host `chdir`), `getcwd`
  reports it, and relative paths (`./usr/...`, which dpkg uses while
  unpacking) resolve against it into the guest root.
- **Precise path prefixes**: `/usr`, `/bin`, `/sbin`, `/etc`, `/Library`,
  `/tmp`, `/var/jb`, `/var/lib`, `/var/cache`, `/var/log`, `/var/db`,
  `/var/tmp`, `/private/var/{jb,mobile,containers,tmp}` map into the root.
  `/var/folders` and `/private/var/folders` stay on the host, so archives and
  temporary files passed on the command line still open.
- **errno semantics**: `__error()` returns a guest slot without refreshing it;
  after each host call the slot is updated only when the call set errno. Before
  this, `readdir` at EOF looked like ENOENT and gnulib's `savedir` failed.
- **readdir** copies the host `struct dirent` into a per-directory guest
  buffer; the guest cannot read host memory.
- **asprintf/vasprintf** copy the formatted text into the guest heap and free
  the host buffer.
- The guest heap is 256 MB, mapped lazily (no memset), because liblzma's
  decoder needs more than the previous 64 MB.

Verified on the host with a test package:

```text
dpkg --unpack kg-test.deb  -> Unpacking kg-test (1.0) ...
                              files written, Status: install ok unpacked
dpkg -l kg-test            -> iU  kg-test  1.0  all
dpkg -L kg-test            -> the extracted paths
dpkg --purge kg-test       -> Removing kg-test (1.0) ...
```

Still failing: real Procursus `.deb` files whose **control archive is gzip**.
The data archive (lzma) decompresses (`dpkg-deb --fsys-tarfile` yields a valid
tar), but the control path copies the compressed member without invoking a
decompressor, so tar receives gzip bytes. Fixing that (libz-ng under the JIT, or
routing gzip through the host zlib) is the next step before `dpkg -i` on a real
package.

Device check (2026-11-10): with `/usr/bin/dpkg` as `probe.macho` and
`KAGURA_JIT_ARGS="--status dpkg"`, the probe ran `dpkg`, exec'd
`dpkg-query`, read the real database and exited 0:

```text
macho: exec -> .../bindfs/var/jb/usr/bin/dpkg-query
macho: run reason=7 halted=1 pc=105b48e84 x0=0
result=ok
```

`dpkg -l` is fixed: `qsort` now redirects `pc` into a small **guest-side
insertion sort** copied into guest memory (KGThunk.S), so the comparator runs as
ordinary guest code and no host re-entry happens. The device listing completes
with `result=ok`.

`dpkg --unpack` with `KAGURA_GUEST_FORK=1` (host fork) still hangs because the
fork copies the KAGURA app including its UI threads. A `sequential` mode runs
the child on the same CPU and completes its exec before returning to the
parent. It snapshots the descriptor table (`dup` copies above the child's
range, protected from the child's `close`, restored afterwards) and flushes the
child's stdio before restoring, which fixes the pipe SIGPIPE and the inherited
stdout for simple cases (`hello_pipe` passes). `dpkg-split` and `dpkg-deb`
start correctly, and a guard keeps the child from closing the host
stdin/stdout/stderr streams, but the child still shares libc's `FILE` list and
the stream objects can be left closed for the parent: `dpkg-deb --control`
produces no files. A per-process fd **and** stdio table (or virtual pipes), or
running the guest in a dedicated helper process, is the next step.

Saved HvCpu states also moved from the stack to the heap: HvCpu is ~5 MB, and a
local copy overflowed the thread stack deep in the call chain.

## Real Procursus packages (P8)

Two fixes made real `.deb` files work on the host:

- **zlib-ng aliasing**: dpkg-deb imports the namespaced `zng_gz*` API. The
  runtime now resolves `zng_gzread`/`zng_gzdopen`/`zng_gzclose`/... to the host
  zlib's `gz*` symbols (opening `/usr/lib/libz.1.dylib` on demand), so gzip
  control archives decompress. Data archives still use the guest liblzma.
- **stdio isolation groundwork**: standard-stream proxies never merge guest
  state back into the host FILE (`noSync`), and a sequential child gets its own
  FILEs on the same descriptors (swapped in and out with the guest proxies).

Host verification with the device's cached Procursus tweak package:

```text
dpkg --unpack neatmenu.deb
  Selecting previously unselected package eg.anubistweaks.neatmenu.
  Unpacking eg.anubistweaks.neatmenu (1.0.0) over (1.0.0) ...
  exit 0, Status: install ok unpacked
dpkg -L eg.anubistweaks.neatmenu
  /var/jb/Library/MobileSubstrate/DynamicLibraries/Neatmenu.dylib
  /var/jb/Library/PreferenceBundles/NeatmenuPrefs.bundle/...
dpkg --verify eg.anubistweaks.neatmenu
  (no output, exit 0)
```

The files exist in the test tree and verify cleanly. This is the first
unmodified, gzip-control/lzma-data Procursus package to unpack under the
runtime.

Device `--unpack` still needs a fork model that does not copy the KAGURA app's
threads. Sequential mode does not yet complete dpkg-deb's two-child
(decompressor + tar) pipeline, so the next step is either a complete
per-process fd/stdio model or moving the guest runtime into the LiveProcess
helper process where a host fork is small.

## Helper-process runtime (P9)

The host can now run the guest runtime inside the LiveProcess appex instead of
the KAGURA app, so a guest `fork` copies a process with few threads:

- `LiveProcess/main.m` gained a `runtime` operation: it writes its PID to
  `<AppGroup>/JITStatus/runtime.pid`, waits for `runtime.go`, waits until its
  own `csops` reports CS_DEBUGGED, then runs `KGDarwinJITProbeRun` with
  `KAGURA_GUEST_ROOT=<AppGroup>/var/jb`, `KAGURA_JIT_REPORT=<AppGroup>/JITStatus/kagura-darwin-jit.txt`
  and `KAGURA_GUEST_FORK=1`.
- `KGJITSetup` prepares that root (dpkg/dpkg-deb/dpkg-query/dpkg-split, tar,
  bash, rm, diff and the six Procursus libraries plus the dpkg database),
  starts the runtime helper, starts a second helper in `enable` mode targeting
  the runtime helper's PID, then writes `runtime.go` and polls
  `runtime.status`. Enable it with `KAGURA_JIT_HELPER=1` together with
  `KAGURA_JIT_ENABLE=1`.
- The LiveProcess target links `libKGDarwinJIT.a` (both targets run the build
  script; it now skips when the library is newer than its sources).

Status: both helpers start on device (`helper runtime started pid=...`,
`helper enable started pid=...`). The run needs the device unlocked and
foreground: a locked device reports `Locked` from devicectl and suspends the
app/appex, so the debugger attach and the probe never complete.

## fork on iOS (P10)

The guest now reaches `fork()` on device, and the answer is definitive:

- `LiveProcess` appex: `fork()` returns -1 with `EPERM`.
- The KAGURA app itself (`KAGURA_FORK_TEST=1`): `fork()` returns -1 with `EPERM` too.

iOS denies `process-fork` to third-party apps and to app extensions, so the
helper-process port cannot restore host fork. The runtime therefore stops at
the first fork inside `dpkg --unpack` (dpkg exits 2).

Along the way the device run exposed a real loader bug: `scandir` was
dispatched to host libc, which called the guest comparator/filter natively and
hung the appex. `scandir` is now implemented in the shim (`KGHostScandirKind`):
entries are copied into guest memory and the callbacks run through
`kg_call_guest`, like `qsort` already did.

Diagnostics added for device runs (all off unless requested):

- `KAGURA_JIT_TRACE_IMPORTS=N` caps the import trace written by the probe
  (the helper sets 4000).
- The helper mirrors its report and status into its own container
  (`tmp/kagura-runtime/`), which `devicectl` can read, because the App Group
  container is not readable that way.
- A helper heartbeat records whether the guest is inside a host call
  (`inhost`, `call`, guest `pc`), which is how the `scandir` hang was found.

## In-process fork (P11)

iOS denies `fork()` with EPERM in both the app and the appex, so the runtime now
emulates processes inside one host process (`KAGURA_GUEST_FORK=inprocess`, or
automatically after an EPERM).

- A process is an `HvCpu` plus a saved loader context (images, guest heap
  pointer, import pages, progname, PATH, cwd, errno slot, jump slots). Guest
  memory stays shared: host addresses remain valid, which is what makes the
  loader work without an address-space translation layer.
- Only one process runs at a time. A forked child shares its parent's stack
  region, so a context switch saves the outgoing stack bytes and restores the
  incoming ones. A child that execs gets a fresh stack from the loader and no
  longer needs the swap.
- `pipe()` creates an unlinked temporary file with independent reader and
  writer descriptors. Guests get real descriptors, so host libraries that read
  them (zlib-ng, lzma, zstd inside `dpkg-deb`) work unchanged. Guest reads at
  the end of a pipe yield to the writer instead of returning a premature EOF,
  and writers never block because the file simply grows.
- A host descriptor is shared by every process that inherited it, so `close()`
  is reference counted: the descriptor is really closed when the last owner
  goes away. `dup2` gives the target guest fd a private `dup()` (per-process
  `fdMap`) so one process redirecting stdout cannot move the host's descriptor.
- `waitpid` reaps emulated children and yields while a child is alive; a parent
  blocked with no runnable process forces EOF on the pipe it waits on.

Current state on macOS (`KAGURA_GUEST_FORK=inprocess`): `dpkg --unpack` runs
the whole pipeline — `dpkg-split`, `rm`, `dpkg-deb --control`, the control
`tar`, `dpkg-deb --fsys-tarfile` and the data extraction — and records
`install ok unpacked` in the status database. `dpkg -s` reads it back.

Three things were needed to get there, all consequences of sharing memory:

- The guest heap is swapped per process at a context switch (a child write must
  not be visible to its parent).
- Writable image segments (`__DATA`, `__BSS`) are swapped the same way: dpkg's
  child strips the trailing slash of the control directory there.
- A host descriptor number is reused after it is closed, so each process
  records the generation of the fd it claimed; a child's stale claim can no
  longer close a descriptor a parent opened later.

Device verification (LiveProcess helper, `KAGURA_JIT_HELPER=1`): the helper
prepares `<AppGroup>/var/jb` with dpkg and its libraries, creates
`var/tmp/kgtest-root`, then runs `dpkg --unpack` on `test.deb`. The device
report shows the whole pipeline and the package ends as
`Status: install ok unpacked`, with its files under the instdir:

```
usr/share/kagura/hello.txt
usr/share/kagura/second.txt
```

The device run needed two more fixes: the instdir has to exist before the run
(dpkg otherwise fails with `error creating directory '.'`), and `qsort` must
sort on the host (the guest-side sort blob spun inside Henge's translated code
on device, while a nested run works there).

`dpkg -i` with maintainer scripts now works on macOS. Four things were needed:

- `environ` pointed at the host array, which the guest cannot read. Hand the
  guest a copy of the array and its strings.
- `getpwuid`/`getgrgid` return host structs; copy the struct and its strings
  into guest memory (bash reads them during startup).
- Guest stdio is the host FILE object, so `dup2(…, 1)` in a script did not
  redirect `echo > file`. Each process remembers the host fd behind its
  stdin/stdout/stderr and the dup2 handler moves the host descriptor too.
- A maintainer script is exec'd directly, so the runtime must honour
  `#!/bin/sh`: it now resolves the interpreter, passes the optional shebang
  argument and the script path, and execs the interpreter.

`getcwd(NULL, 0)` is also supported now (bash uses it; without it bash reports
a bogus `getcwd: Inappropriate ioctl for device`).

Result: a test package with a `postinst` installs with
`--force-script-chrootless` (dpkg's chroot needs root, and the runtime's path
mapping already handles `/var/jb`), the script runs under bash, and the status
becomes `install ok installed`.

Device run (`kg-install-test.deb` present): the helper copies every dylib from
`usr/lib` (bash needs readline, history and ncursesw) and runs

```
dpkg --admindir=<root>/var/lib/dpkg --instdir=<root> --force-script-chrootless -i <deb>
```

dpkg unpacks, execs the postinst through `#!` → `bin/sh` (bash), the script runs
and writes `var/tmp/postinst-ran.txt`, dpkg exits 0 and the appex reports
`result=ok`.

## apt (in progress)

`apt-get` now loads (bind addends, long C++ mangled imports, Objective-C class
imports) but crashes during its C++ startup. The images use `__init_offsets`
instead of `__mod_init_func`; the runtime walks those and calls the
constructors through the interpreter, but several of them do not return
(`kg_call_guest` ends with the CPU halted) and the program then dereferences a
NULL object. Running guest static initializers from outside a guest run is the
open problem. Until that is solved, the JIT runtime covers dpkg/bash but not
apt; KAGURA's existing package layer still drives Sileo installs.

Guest TLS is now in place: each process gets a 64 KB thread block at
`tpidr_el0` and the loader pre-assigns every `__thread_vars` descriptor (key 1,
a 256-byte slot offset), so the TLV fast path never calls `__tls_get_addr`.

apt still fails, but further along:

- `operator new`/`delete` now allocate from the guest heap (the host operators
  returned host pointers that the guest cannot touch).
- `__tlv_bootstrap` is implemented in the runtime: a `__thread` descriptor
  without a key gets a slot in the guest thread block and the address is
  returned, so unpatched descriptors work too.

apt now builds its string objects and reaches its update/install code. The
SIGBUS was dyld's thread-local finalizer calling a guest destructor natively
(`_tlv_atexit` had registered `pkgAcquireStatus::~pkgAcquireStatus` with dyld);
stubbing `_tlv_atexit` (and `__cxa_thread_atexit`) removes that.

The remaining fault is architectural: Procursus has no guest `libc++`, so apt's
C++ runtime is the *host* libc++. Function imports work through trampolines, but
**data imports from libc++ — vtables, VTT and typeinfo — are host pointers whose
entries the guest cannot call**. `std::ofstream`'s VTT is the first one hit
(`ldur x8,[x8,#-0x18]` on a host address).

A first C++ ABI bridge is in place: `__ZTV...` imports are rebuilt as guest
vtables whose slots are import trampolines, and `__ZTT...` (VTT) entries point
at the matching guest address points (the host entries point at address points,
so the proxy keeps the -16/-8 typeinfo/offset fields). The ofstream VTT now has
its four entries and apt gets past object construction.

The proxy now copies the vtable prefix verbatim (vbase offsets, offset-to-top,
typeinfo) and replaces only the executable slots, so byte offsets used for
sub-vtables stay valid. apt still faults: the tables reached through `dladdr`
at this point are construction vtables (`__ZTC...`) whose layout differs from a
normal vtable, and host libc++ also assumes vtable/typeinfo identity.

Conclusion: driving host libc++ against guest objects is not a small fix. The
robust route is a **guest** libc++/libc++abi built for arm64-apple-ios, so all
C++ code and data are guest code. That is a separate build project; the
dpkg/bash path does not need it (they are C).

Next: apt (`apt-get install`).

## apt on the guest runtime (state after P11)

A **guest** libc++/libc++abi is now part of the recipe: build the LLVM runtimes
for `arm64-apple-ios` (`libcxx`, `libcxxabi`, `-DLIBCXX_ENABLE_SHARED=ON
-DLIBCXXABI_ENABLE_SHARED=ON`, `CMAKE_OSX_SYSROOT=$(xcrun --sdk iphoneos
--show-sdk-path)`) and put `libc++.1.dylib` / `libc++abi.1.dylib` in
`<root>/usr/lib`. The loader prefers those over the host copies
(`kg_is_host_library`), so all C++ code and data are guest code.

Process/fd model fixes that apt needs:

- **Real pipes** with per-process fd tables, reference counting and
  generations, plus a cooperative `select`/`pselect` (poll-based readiness,
  deadlines, wake-ups). Writes that go through host stdio cannot wake a waiter,
  so the scheduler re-checks blocked sets before forcing a timeout.
- **Per-process saved stdio copies** (`F_DUPFD 900+`): a child's `dup2(…, 1)`
  cannot steal the parent's stdout, and a zombie's copies are closed so pipes
  reach EOF.
- **Host cwd follows the guest cwd** (`chdir` + per-process cwd). Relative
  paths that stay on the host (temp dirs under `/var/folders`) otherwise
  resolve against the wrong directory and `dpkg-deb` cannot find its
  extracted `control`.
- **chroot-like path mapping**: every absolute path lives in the guest tree
  except a host bypass list (`/dev`, `/System`, `/private`, `/var/mobile`,
  `/var/folders`, …). Explicit `/var/jb/...` is always the guest tree, and a
  symlink whose target is an absolute guest path is created with the host
  path so the kernel can follow it.

libc shims added for apt (all allocate into the guest heap):

- `getaddrinfo`/`freeaddrinfo` (result chain and sockaddrs copied),
- `getline`/`getdelim` (the host buffer is copied into the guest buffer apt
  passes, and `*lineptr`/`*n` are updated),
- `mmap` of regular files (read into a guest buffer) and anonymous maps,
- `mkstemp`/`mkdtemp` family (host path translated, generated basename copied
  back), `statvfs`, `symlink` targets, `kill(2)` on virtual pids, `pselect`,
  and `SIGPIPE` kept ignored on the host.

Verified end to end on macOS: `apt-get update` (local `file:` repo),
`apt-get download`, `apt-get install --print-uris`, `dpkg --unpack`,
`dpkg --configure`, and `apt-get install` (package reaches
`install ok installed`). `apt-get update` over `http://apt.procurs.us` also
connects, resolves and downloads.

Two process-model bugs were fixed last:

- `kg_request_exec` fell off the end of a non-void function, so the caller
  read a garbage result, treated the exec as failed and let the guest run the
  code after `execlp` while the run loop still performed the exec later.
  dpkg printed `unable to execute … (No such file or directory)` for programs
  that had in fact started. It now returns 1 explicitly.
- The **JIT region size matters**: with the harness's old 8 MB region, apt's
  workload filled the translator's block space and requested a flush; the
  stop-the-world barrier then wedged because the emulated processes all share
  one `HvCpu` per-CPU state. The harness now reserves 256 MB and the iOS probe
  128 MB. With that, `apt-get install`, `remove` and `dpkg -l` run without
  stalls or spurious errors.

Final verified flow on macOS (local `file:` repo):

    apt-get update      -> lists + Release committed
    apt-get install -y  -> fetch, dpkg --unpack/--configure, install ok installed
    apt-get remove -y   -> files removed, status cleared
    dpkg -l             -> queries through dpkg-query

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

## Device run: apt-get over https (iOS 27.0.1)

The runtime reaches the real repositories from the LiveProcess appex: the
https method starts, exchanges `100 Capabilities`, connects to
`apt.procurs.us`, `havoc.app` and `repo.chariz.com`, and all three
`InRelease` files are downloaded and committed.

One device-only hang was a runtime bug, not apt state:

- Henge registers every `HvCpu` in `HvMachine::cpus[]` when it is reset, and
  code-page protection (`hv_tlb_protect_code_page`, called from `lookup()` on
  the first translation of a code page) walks that list. Our in-process
  scheduler gives each emulated process its own `HvCpu`, but `cpus[0]` kept
  pointing at the CPU of whichever process ran last. When that process was
  reaped, `free(proc->cpu)` left a dangling pointer and the next translation
  read `cpu->index` out of the freed 5 MB allocation. The JIT thread faulted
  inside `hv_tlb_protect_code_page+0xc` with the guest PC still parked at
  `pkgAcquire::Queue::Cycle`, which is what the watchdog reported.
- Fixed by keeping `HvMachine::cpus[0]`/`cpu` in step with the scheduler
  (`kg_proc_register_cpu` on every switch and at init, `kg_proc_unregister_cpu`
  before `free(proc->cpu)` in `kg_proc_reap`).

Diagnostics that found it stay behind env vars, off by default:
`KAGURA_WATCHDOG` (guest PC/backtrace and per-host-thread PC/suspend state),
`KAGURA_DEADLOCK_TRACE` (image bases, queue dump), `KAGURA_PIPE_TRACE`
(pipe read/write/release accounting) and `KAGURA_STDIN_TRACE`.

Open issue: after the `InRelease` files are committed, apt prints
`Method https has died unexpectedly!` once per https queue and exits 100.
The methods themselves exit 0 (they stop after their first request instead of
blocking on stdin); apt then sees EOF on the response pipe. The same happens
on the macOS harness, so it is in the shared process/select emulation, not in
the device layer. The macOS harness reproduces it in seconds, which is the
place to continue.

### Why the methods stop (next lead)

With `KAGURA_FAULT_TRACE=1` the https method takes a data abort at
`libc++.1.dylib+0x24990`, the `std::string` copy constructor:

    ldrsh w8, [x1, #0x17]      ; x1 = 0x10, far = 0x27

so it copies a string from `0x10` (a null object plus a member offset). The
same pc and register appear in every https instance. `KAGURA_DEADLOCK_TRACE`
places the pc in libc++ and the exception log shows an EL0 synchronous
external abort, which Henge delivers to the guest vector (VBAR is 0, so it
lands at 0x200 and the process stops). The block ring earlier showed
`std::__throw_bad_array_new_length` and libc++ locale/stream teardown, so the
sequence is: a throw during method cleanup, unwinding into a landing pad, and
a string copy from a not-yet-constructed member. Henge's `run()` returns
`HV_EXIT_*` for that state and `KGMachORunMachine` currently treats any
non-yield return as a clean process exit, which is why apt sees only EOF on
the method pipe ("Method https has died unexpectedly").

Next steps: log `__cxa_throw`/`_Unwind_RaiseException` calls and the size
passed to the failing container operation, and make the run loop report the
`hv_run` reason instead of assuming an exit.

### TLS, stdio FILEs and signal handlers (device apt follow-up)

After the CPU-list fix, `apt-get update` fetched every `InRelease` but each
https method still died while it was cleaning up. Three separate process-model
bugs were behind that:

- **TLS was global.** `kg_tls_allocate()` returned one block for the whole
  machine, so after a method exec()ed, `__tls_get_addr` in another process
  returned the *new* process's block. libapt's thread-local `_GlobalError`
  then lived in a different process's heap and `RevertToStack()` copied a
  `std::string` from `0x10`. The block and its used size now live in
  `KGProcState` (saved/restored on every switch) and are reset for each
  loaded image set.
- **The stdio FILE table is host code.** Guest copies of `FILE` carried
  `__sread/__swrite/__sseek/__sclose` (host addresses). Gnutls' gnulib
  `fseeko` fallback calls `_seek` directly, which Henge tried to translate as
  guest code. The four pointers are now hidden in the guest copy (and never
  merged back into the host FILE), so callers take their NULL fallback.
- **`pthread_once` ran the guest init routine natively.** The host
  `pthread_once` called a guest callback, which faults outside Henge. It is
  now a guest-side shim that runs the routine through the interpreter.
- **Signal handlers were registered with the host.** apt installs a SIGTERM
  handler; the host then called the guest handler natively (SIGBUS at the
  handler address, often during `getline`). `signal()`/`sigaction()` now keep
  guest handlers in `KGProc` and never hand them to libSystem.

`getline` on a pipe now sets the descriptor non-blocking and yields the
reader (BlockedRead) on EAGAIN, so a host `getline` cannot stop the writer
process from running.

With those, the https methods survive their shutdown: the macOS harness gets
past fetching and certificate verification and starts signature verification.

Open: the gpgv path. apt's `ExecGPGV` reports
`Splitting up P\x7f\x02\x10p into data and signature failed` — the `%s` file
name is corrupted — and gpgv itself logs `[GNUPG:] NODATA`. The InRelease file
on disk is a valid clearsigned file, so the detached-signature split reads a
damaged `std::string` (or the wrong argument) in the forked child. This is the
next thing to trace; `KAGURA_READ_DUMP=1` dumps the gpgv method's file reads
and non-stdio pipe writes, and `KAGURA_STDIN_TRACE=1` dumps its stdin.

### Device: fetching and certificates done, gpgv is the last step

`KGJITSetup` now copies the CA bundle (`etc/ssl`) and `gpgv`/`gpg` into the
runtime root together with the apt binaries. On device the https methods then
verify the TLS certificates and apt commits every index:

    Finished: /var/jb/var/lib/apt/lists/apt.procurs.us_dists_1900_InRelease
    Finished: /var/jb/var/lib/apt/lists/havoc.app_._InRelease
    Finished: /var/jb/var/lib/apt/lists/repo.chariz.com_._InRelease

Signature verification is the remaining failure:
`GPG error: ... Signed file isn't valid, got 'NODATA'`.

The gpgv method calls `VerifyGetSigners(Path.c_str(), Itm->DestFile.c_str())`
and forks before `ExecGPGV(outfile, file)`. In the forked child the first
argument ends up empty, so `ExecGPGV` treats the item as detached and calls
`VerifyDetachedSignatureFile("")`; `fopen("")` resolves to the runtime root,
which is a directory, and the read fails with EISDIR (then apt writes the
`[GNUPG:] NODATA` status). `KAGURA_READ_DUMP=1` shows it directly:

    gpgv-open pid=20006 _fopen "" -> .../var/jb   lr=libapt ExecGPGV+2504

The `std::string` object at the `c_str()` call is not empty (a 57-byte
libc++ long string), but its data pointer points into the guest heap and the
bytes read back as zero after the fork/switch. A fork snapshot of the heap
is now taken (`kg_proc_save_heap(child)` in `kg_proc_fork`) and
`posix_spawn` is emulated as a pending exec for libiosexec, but the string
still comes back empty. Next: dump the string object and its data buffer
across the child's first switch and find who zeroes or restores that range
(the buffer sits near the end of the heap snapshot).

The empty string is now measured: at the child's `fopen("")` the libc++ string
object on the stack says length 57, but its data pointer is
`guest_heap + 138624` while the child's fork snapshot is only 138528 bytes
(`savedUsed == heapSaveUsed == 138528`). The buffer starts 96 bytes past the
snapshot, i.e. it was allocated after the fork was taken, yet the child's
string object points at it. In a real COW fork the child would still see the
pre-fork buffer; our child is observing the parent's post-fork heap. The next
fix is to make the stack/heap isolation airtight (the child's stack restore
and the parent's post-fork allocations), then the gpgv argument will be the
real path.

### Insecure diagnostic mode exposes the next failure

`KAGURA_APT_INSECURE=1` adds
`Acquire::AllowInsecureRepositories`/`APT::Get::AllowUnauthenticated` to the
runtime's `zz-runtime.conf` (opt-in; the default remains verifying). With it
apt accepts the repositories despite the broken gpgv method and moves on to
fetching the `Packages` indexes. That fetch now fails on the device with:

    E: ... Error writing to file - write (9: Bad file descriptor)
       Problem closing the file ... - close (9: Bad file descriptor)

so the next bug is in the fd/file-proxy lifetime of the https method, not in
the signature path.

For gpgv itself: the empty `FileGPG` string is written correctly by the copy
into the temporary (`watch-after` shows the full path), but by the time
`fopen` runs the first byte is NUL and the block header before the data
pointer is zero — the data pointer is not a live guest-heap block payload.
The string lives inside a larger object (the words after the 24-byte string
are unrelated), so the buffer pointer is forged or the allocation came from
an unexpected allocator. Henge's `watch_va` does not see the store (JIT fast
path), and no host `memcpy`/`memset`/`str*` touches it, so the next step is a
hardware watchpoint or a guest-side std::string probe.

### fd numbers reused by files kept stale pipe identities

In insecure mode apt then fails with

    E: Unable to seek to 0
    E: Unable to seek back in message for file .../apt.procurs.us_dists_1900_Release
       - lseek (29: Illegal seek)

A regular file had been given a descriptor number that still carried an old
pipe entry in `g_fdPipe`, so the lseek shim answered ESPIPE. Clear the pipe
identity whenever `pipe()` or an open-like call returns a descriptor, so a
reused number is never mistaken for a pipe.

### Hardware watchpoint on the gpgv path buffer

`KAGURA_WATCH_STORE=1` dumps the buffer header right after the path copy
(`watch-hdr`) and arms an ARM64 store watchpoint through
`thread_set_state(ARM_DEBUG_STATE64)` (`WCR = 0x1ff5`).

Immediately after the copy the allocation is healthy:

    watch-hdr dst=... size=50 magic=4b41475552414842 first=2f626a2f7261762f
    ("/var/jb/...")

The watchpoint traps are delivered and single-step value capture works:

    WATCHPOINT HIT ... hostpc=_platform_memmove+... watch=...217b0
    WATCHPOINT GUEST pc=libc++abi+0x159dbc lr=libc++ basic_filebuf::open+68 ...
    WATCHPOINT VALUE watch=...217b0 after=2f626a2f7261762f   ("/var/jb/")

So the first stores into the buffer are legitimate path copies; they do not
zero it. Re-arming on the same address keeps hitting the same instruction
(the single-step/resume is not advancing; XNU may mask MDSCR_EL1.SS for user
threads), so the next step is to drive the watchpoint from LLDB, which knows
how to step over the store and re-arm, and to catch the later store that turns
the first byte into NUL.

### Root cause of the gpgv path corruption: FILE proxies leak across fork

The watched buffer was overwritten inside `_fopen`, not by a guest store:

    proxy-sync-overlap guest=7010021d90 watch=7010021de0 host=20b356418
    trace-zero ... import=_fopen(27)

A guest FILE proxy is a 256-byte copy in the guest heap. The proxy table was
global, so a proxy the **parent** created after the fork had a guest address
inside the **child's** heap (both bump-allocate from the same fork point). The
child's `_fopen` then ran `kg_file_sync_from_host()` over every proxy, copying
the host FILE struct over the child's `std::string` buffer — first byte 0,
`fopen("")`, EISDIR, `[GNUPG:] NODATA`, and the control-character message.

Fix: give each proxy an `owner` pid and a fork serial, and only use proxies
that the current process created or inherited **before** its own fork
(`owner == pid || serial < forkSerial`). After this, the NODATA / "Splitting
up ..." / control-character errors disappear from `apt-get update`.

The next step is the gpgv helper: the Procursus apt calls
`/var/jb/usr/bin/apt-key` (which needs `kagura-gpgv-verify`). The harness now
provides a small wrapper that execs `gpgv`; the gpgv method forks and then the
child crashes before the exec reaches the loader, which is the next bug.

After the proxy fix, `apt-get update` runs the gpgv method cleanly but the
method reports `Unknown error executing apt-key`, and the `Popen` children
forked for `apt-key --dump-options` never reach the loader's exec hook (no
exec/spawn log). The Procursus build uses `Dir::Bin::apt-key`; the device's
apt-key is a script calling the missing `kagura-gpgv-verify`. Next: make the
apt-key/kagura-gpgv-verify pair exist in the runtime root and trace how
libapt/libiosexec launches it (direct syscall vs import).

A failed exec can leave a half-built, already unmapped heap; saving that heap
on the next switch crashed the harness. `kg_proc_save_heap`/`restore_heap` now
check the mapping, and the exec-failure path clears the heap state.

### Wait and stdio follow-up (2026-11-13)

The in-process dispatcher handles the distinct argument layouts of `wait`,
`wait3`, `waitpid`, and `wait4`, and only reaps or wakes a process's own
virtual children. A Henge fault loop is reported as a guest SIGSEGV instead
of silently returning the previous exit status. `make -C Tools/darwin-jit
test-wait` checks these wait variants, nonzero exit codes, a faulting child,
and nested fork/stdio output; it also ran against a clean pinned Henge tree
with the existing patches applied.

Shared host stdio must not expose its host buffer to guest inline `putc` and
`getc` macros. Its guest FILE proxies force the slow paths, and guest EOF/error
flags are saved per virtual process. Stdio is flushed before switching process
descriptors. Descriptor validation uses the resolved descriptor after `dup2`.
Absolute links whose targets are in the guest root are returned by `readlink`
in the `/var/jb` namespace rather than exposing the container path.

In the existing macOS test root, `dpkg --configure -a` finished with guest
status 0, zsh reached `install ok installed`, and `zsh -c` ran. That zsh test
was not a clean installation: the root had been modified by earlier failures,
grep and its dependency were supplied separately, and dpkg logged signal
restoration warnings. Subsequently, with the clean patched Henge build,
`apt-get update` verified Procursus's InRelease using gpgv and exited 0;
installing the previously absent `hello` package from those lists also exited
0, recorded `install ok installed`, and printed `Hello, Procursus!` when run.
Guest TMPDIR is `/var/jb/tmp`, including in the guest's environment copy.
The Henge patches now include RAM-region recycling. Guest heap cache entries,
including host data-import slots, are invalidated when their backing region is
released. The harness also translates `scandir` paths before opening them:
without that translation dpkg could overlook pending update journals. After this
fix, a copy of the previously interrupted test root recovered its journals with
`dpkg --configure -a` and reinstalled `hello`, `unzip`, and `less` together
with guest status 0. `make -C Tools/darwin-jit test-scandir` checks a guest
filter callback, root-relative path translation, and repeated FILE open/close.

The test root was not pristine; this does not establish general package
compatibility. The signal-restoration warnings still appear. Complete
filesystem write confinement, FILE lifetime under all fork patterns, and
on-device package verification remain outstanding.

### Effective apt trust store (2026-11-14)

apt-key is still an in-process shim, but it no longer guesses keyrings. apt
hands every child process a generated configuration through `APT_CONFIG`, and
that file uses apt's own relative form (`Dir "/"`, `Dir::Etc
"var/jb/etc/apt"`, `Dir::Etc::trusted "trusted.gpg"`). Treating relative
values as invalid made signature verification fail with `Couldn't execute
/var/jb/usr/bin/apt-key`, because apt-key exited before gpgv ran.

`kg_apt_trust_paths` now reads the same configuration surface apt does:
`APT_CONFIG` when present, otherwise `/var/jb/etc/apt/apt.conf` followed by
`apt.conf.d` in sorted order, starting from Procursus's compiled-in defaults.
`Dir::Etc::trusted` and `trustedparts` are expanded relative to `Dir::Etc`,
which is expanded relative to `Dir`, exactly like `Configuration::FindFile`.
`#include`, `#clear`, `$(...)` variables, broken quoting and unreadable files
fail closed; an explicitly selected `--keyring` is never widened.

`Tools/tests/test-jit-apt-config.sh` uses the guest's own `apt-config` as the
oracle for both absolute and relative configurations and compares every
keyring the shim passes to gpgv. With this in place, a signed
`apt-get update` against `repo.chariz.com` completes with guest status 0 and
writes the verified index into the guest lists directory.

The write boundary now also covers `openat` with a dirfd, `fopen`, `unlink`,
`rename`, `mkdir`, and `rmdir`, resolves guest symlinks without following
them to the host, and refuses writes outside the guest root. `open` and
`openat` are variadic, so the creation mode is the first variadic argument
and the guest ABI passes it on the stack; reading a register instead created
files with a stale mode (dpkg's 0640 database lock came out as 0150, and the
next dpkg invocation could no longer lock the database, so `apt-get remove`
failed). The boundary reads the stack argument and the write-boundary test
asserts the resulting 0640/0600 modes. That is why the
verification fixtures must live under `/var/jb/...`; pointing apt at a host
directory now fails instead of writing through the guest.
