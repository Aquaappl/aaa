# KGEllekit

`Resources/Fonts/KGEllekit.dylib` is an iOS build of
[ElleKit](https://github.com/tealbathingsuit/ellekit) used as KAGURA's
SpringBoard tweak substrate.

- Upstream commit: `1017a0d09606ea49ba8bc4d6cccc530d372e640e`
- Build: Xcode 27, `ellekit` scheme, Release, `generic/platform=iOS`,
  `IPHONEOS_DEPLOYMENT_TARGET=15.0`, code signing disabled.
- KAGURA loads it with `RTLD_GLOBAL` before scanning tweak dylibs. The legacy
  host `MSHook*` functions are hidden so tweaks resolve ElleKit's full
  Substrate implementation.
- `Documents/bindfs/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate`
  is a symlink to the small `KGCydiaSubstrate` forwarding shim, not a second
  copy of ElleKit. Loading a second ElleKit copy registers duplicate Swift
  classes and crashes the process.
- Tweak dependencies that point at the old rootful `/Library/Frameworks/...`
  paths are rewritten to `@loader_path/.KGCydiaSubstrate` when the tweak is
  prepared. `KGCydiaSubstrate.dylib` is a small forwarding shim, not another
  copy of ElleKit.

See `LICENSE` (BSD-3-Clause).
