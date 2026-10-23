# Settings guest integration

`KAGURASettings` is an arm64 UIKit application target. Its post-build phase converts
MH_EXECUTE to MH_DYLIB, preserving LC_MAIN and adding LC_ID_DYLIB before Xcode's
CodeSign phase. KAGURA depends on it and copies the signed app into its resources.
No host in-process guest backend is involved. Regenerate the project with XcodeGen.

Parent integration still required:

* In LiveProcess, use KGInstallGuestPayload to stage `KAGURASettings.app` from the
  host bundle; launch bundle ID `jp.amania.kagura.settings` using the existing guest
  loader. Do not invoke its main from the host.
* Before starting the guest, set `KAGURA_SETTINGS_CONFIG` to a readable JSON file
  in the guest/appex sandbox. Refresh it from KGEnvironmentStore/KGBootloader.
  No Objective-C integration header or linked host classes are required.
* JSON optional string keys: `hostVersion`, `firmware`, `signing`, `ipa`, `ssh`.
  Use non-sensitive display summaries only, never private keys or credentials.
* Optional `routes` dictionary uses keys `firmware`, `signing`, `ipa`, `ssh` and
  values containing existing, actually implemented `kagura:` navigation URLs.
  Omit unsupported routes. No route names/handlers are invented here. The host
  must support forwarding UIApplication openURL requests from the appex guest.
  Navigation must never itself execute installation or signing operations.

Missing/malformed config is an honest “Not supplied by host” state. Config is read
on launch and activation. Appearance and reduce-motion preferences use guest
NSUserDefaults and apply only here (host-wide preferences require a future
explicit bridge). iOS Reduce Motion always takes precedence. There are no
firmware/signing/IPA/SSH mutation controls in this guest.

Validation: build ONLY KAGURASettings with separate DerivedData after generating
a scratch project. Verify `otool -h` reports DYLIB, `otool -l` retains LC_MAIN and
LC_ID_DYLIB, and verify the signed device payload with `codesign --verify --strict`.
Device launch, URL forwarding, Dynamic Type/VoiceOver, and preference persistence
need integration testing. No device deployment is performed by this target.
