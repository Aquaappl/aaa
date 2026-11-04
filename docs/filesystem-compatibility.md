# Host-side filesystem compatibility

No Sileo source or firmware payload change is required for these hooks. The host
maps virtual paths through `KGBindfsMapPath` before file operations enter system
frameworks whose internal calls cannot reliably be interposed.

Objective-C coverage includes NSData file/URL reads and writes (including URL
initializers), NSString reads, FileHandle path/URL factories, FileManager and URL
symlink resolution. Swift Foundation can bypass those Objective-C methods.

`Sources/App/KGSwiftFileIO.swift` therefore provides Swift-ABI replacements for the
SDK entry points of Data URL reads/writes, String URL reads (explicit or detected
encoding), and URL symlink resolution. Each replacement keeps the original
Foundation type, argument ownership and signature. A dyld image callback rebinds
matching imports in non-system images. The host executable and shared-cache
images are excluded; the host replacements call the original functions through
the host's untouched import slots. Unknown ABI symbols are not guessed or
patched. This is not complete virtualization of all shared-cache internals.

Current signatures are tested with the iOS 27 SDK/runtime. Additional API/ABI
variants require their own matching shim and regression test, not an arbitrary
cast to one universal function type. File-not-found errors and read/write
options are delegated to Foundation after mapping. Symlink resolution preserves
the guest namespace, including `/var` versus `/private/var` container aliases.

## Real-device verification (Debug)

Launch with `KAGURA_FS_PROBE=1` (and optionally `KAGURA_FS_READ_DEBUG=1`) and
continue past Bootloader. The Debug-only KGProbeTool framework runs an isolated
Swift/Objective-C/C fixture in a unique runtime tmp directory and deletes it
afterwards. It tests reads, symlinks, atomic replacement, writes and missing-file
errors, then compares Swift and C reads of both dpkg status paths without
modifying the database. Reports contain byte counts, not status contents.

Copy `Library/Application Support/KAGURA/fs-probe.json` out of the app container
and run:

```sh
python3 Tools/tests/check-fs-probe.py path/to/fs-probe.json
```

`KAGURA_FS_READ_DEBUG=1` also records the paths/byte counts of actual guest
Swift Data reads in kagura.log. It does not log file contents. The probe framework
is not shipped in Release; the compatibility layer is part of the host itself.
