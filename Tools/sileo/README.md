# Sileo payload (rootless build)

KAGURA ships Sileo as `Resources/SileoPayload`. The app is loaded in its own `LiveProcess.appex`, so the
payload cannot be a stock `.ipa`: it has to be a re-signed `MH_DYLIB` whose paths work with the
rootless layout (`CommandPath.prefix == "/var/jb"`).

The appex exports the real dpkg directory as `KAGURA_DPKG_DIR`; Sileo uses it for
Foundation reads while command paths retain the rootless namespace. See
`docs/sileo-appex-install-verification.md` for the real Sileo → apt → dpkg placement
test, its independently verified result, and the opt-in fixture test instructions.

Upstream Sileo does not build against the current SDK and expects rootful semantics in one place
(the database/cache directory), so it is built from source with a handful of small patches.

## Build

The checkout and its derived data live under `~/Library/Developer` (`SILEO_SRC` /
`SILEO_BUILD` override them). They are deliberately **not** in `/tmp`: the OS clears `/tmp`, and a
cleared tree takes every local patch with it.

```sh
# once: fetch upstream
mkdir -p ~/Library/Developer/sileo-src
curl -sL https://codeload.github.com/Sileo/Sileo/zip/refs/heads/main \
  | tar -x -C ~/Library/Developer/sileo-src

cd ~/Library/Developer/sileo-src/Sileo-main
xcodebuild -project Sileo.xcodeproj -scheme Sileo -resolvePackageDependencies \
  -derivedDataPath ~/Library/Developer/sileo-build

$ROOT/Tools/sileo/patch-sileo.sh          # all patches below, idempotent

xcodebuild -project Sileo.xcodeproj -scheme Sileo -configuration Release \
  -sdk iphoneos -destination generic/platform=iOS \
  -derivedDataPath ~/Library/Developer/sileo-build \
  IPHONEOS_DEPLOYMENT_TARGET=16.0 \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build
```

`Tools/sileo/patch-sileo.sh` applies every patch in this document (plus the preflight-write and
diagnostics patches it also documents), so the tree can always be rebuilt from a fresh checkout.

`IPHONEOS_DEPLOYMENT_TARGET=16.0` is required: the project sets 11.0, below the minimum the current
SDK accepts.

## Source patches

1. `Sileo/AppDelegate.swift` — do **not** prefix the Evander cache directory with
   `CommandPath.prefix`, and do not delete the unprefixed directory.

   ```swift
   EvanderNetworking.CACHE_FORCE = .libraryDirectory
   // keep the real app-container path; see the comment in the file
   _ = CommandPath.prefix
   ```

   Why: `DatabaseManager` and CFNetwork open the database/cache through libsqlite3, which resolves
   paths where an in-process host cannot interpose. A `/var/jb/...` database path is therefore
   unopenable, while everything apt/dpkg related (`sourcesListD`, `lists`, `dpkg`, `aptget`) keeps
   using `/var/jb/...`.

2. `Sileo/Backend/C Contrib/dpkgversion.h` — add `#include <sys/types.h>` (`uint` is no longer
   pulled in transitively).

3. `Sileo/Backend/C Contrib/dpkgversion.c` — replace `strrchr(".-+~:", character)` with explicit
   character comparisons. With a constant haystack clang folds the call into `memrchr`, which
   Darwin does not provide, so the link fails.

4. `Alderis` (SPM dependency, patched in the package checkout) —
   `Alderis/ColorPickerInnerViewController.swift`: rename the private property `tab` to
   `alderisTab` (declaration and the single assignment in `viewDidLoad`). UIKit 26 declares
   `UIViewController.tab: UITab?`, so the old name is an invalid override. Local variables named
   `tab` must keep their name.

5. `Sileo/Backend/Repo Manager/RepoManager.swift` — do **not** delete the previously stored index
   when a freshly downloaded one fails validation.

   ```swift
   } else if releaseFileContainsHashes && !isPackagesFileValid {
       log("Keeping the previously stored \(packagesFileDst.lastPathComponent): the new download did not validate.", type: .warning)
   }
   ```

   Why: the destination is `CommandPath.lists`, i.e. `/var/jb/var/lib/apt/lists/...` — the same
   directory and the same file names apt uses. Deleting it on a failed refresh of one repository
   wiped the package index that apt had just written, and apt then reported every package as
   "not installable" for the rest of the session.

## Packaging

`Tools/sileo/package-sileo.sh` turns the built `Sileo.app` into `Resources/SileoPayload`:

- `CFBundleIdentifier` → `org.coolstar.SileoStore` (the source project uses `com.amywhile.sileo`;
  the host registers the guest under the SileoStore identifier)
- keep the prebuilt `liblzma.5.dylib` / `libzstd.1.dylib` from the previous payload
- Mach-O `filetype` 2 (`MH_EXECUTE`) → 6 (`MH_DYLIB`)
- convert `LC_LOAD_DYLINKER` into `LC_ID_DYLIB` (same 32-byte command; dyld refuses to dlopen an
  `MH_DYLIB` without it)
- append `LC_RPATH @loader_path` (the two codec dylibs sit next to the binary and are referenced as
  `@rpath/...`)
- re-sign every inner binary and the bundle with the same Apple Development identity as SBHost

The staged copy inside the app container is refreshed when the payload's size **or** modification
time changes (`Sources/LC/LCBootstrap.m`), because two builds that differ only in load commands keep
the same byte count.
