# Firmware ZIP format (v1)

This is KAGURA's user-space runtime archive, not an IPSW, system firmware or a
kernel image. SpringBoard frameworks continue to come from the running iOS.

## Build

```sh
python3 Tools/make-firmware.py \
  --bootstrap Resources/ProcursusBootstrap \
  --sileo Resources/SileoPayload \
  --apt Resources/APTPayload \
  --version 1.0 --output dist/KAGURA-Firmware-1.0.zip
```

Use KAGURA-compatible, already converted arm64 payloads: Sileo and apt must have
their in-process Mach-O layout and reserved signature space. An arbitrary Sileo
IPA or Procursus apt executable is not a substitute. The packager does not
convert binaries; use the existing Sileo/apt packaging tools first.

ZIP root:

```text
manifest.json
ProcursusBootstrap/
SileoPayload/
APTPayload/
```

Manifest:

```json
{
  "format": "kagura-firmware",
  "formatVersion": 1,
  "version": "1.0",
  "architecture": "arm64",
  "files": {
    "SileoPayload/Sileo": "<lowercase SHA-256 of file contents>"
  },
  "links": {
    "ProcursusBootstrap/usr/bin/example": "actual-tool"
  }
}
```

`files` must list **every regular file**, except `manifest.json` itself. At minimum
the archive must include `ProcursusBootstrap/usr/bin/dpkg`, `SileoPayload/Sileo`,
`SileoPayload/Info.plist` (with `CFBundleExecutable = Sileo`) and `APTPayload/apt-get`.
Directories are implicit. ZIP symlink entries, special files, encrypted ZIPs,
ZIP64 and split ZIPs are rejected. Stored and DEFLATE entries are supported.
Optional `minimumKaguraVersion` and `minimumIOSVersion` fields accept numeric
versions such as `"1.0"` and `"27.0"`; incompatible imports are rejected.

Links are declared separately, created only after hashing all real files, and
must resolve within their own component. Broken/cyclic links and links used as
parents of other entries are rejected. The packager converts absolute links to
component-relative targets (`/var/jb/` is stripped for rootless bootstrap links).

Limits: 1 GB compressed, 2 GB expanded, 256 MB per file, 16 MB manifest.
Credentials (`.p12`, `.p8`, `.mobileprovision`) are excluded by the packager.

## Import and activation

Bootloader → Firmware → Import ZIP. Import copies the provider's file into a
private snapshot, validates ZIP paths/CRC/sizes and manifest SHA-256 hashes, then
stores an immutable release in `Library/Application Support/KAGURA/Firmware`.
Verification alone does not activate the release. The installer builds an
isolated runtime candidate, copying the current bindfs when updating and merging
missing bootstrap files without overwriting existing real package-owned files.

The **host-owned** `Resources/Setup/setup.sh` then runs on KAGURA's in-process
minish, never a script supplied by the ZIP. It creates apt configuration/keyring
directories, apt list/archive scratch directories, dpkg work directories and a
sticky temporary directory. Native checks verify those paths stay inside the
candidate, are directories and are writable, and require a nonempty dpkg status
database. Setup does not fabricate installed-package records or GPG keys.
The canonical dpkg admin directory is `var/jb/var/lib/dpkg`. Sileo's
`var/jb/Library/dpkg` is a relative directory symlink to the same location, so
status, file lists, updates and locks cannot diverge. Matching legacy copies are
merged inside the candidate before linking; conflicting files abort setup and
leave the active runtime untouched. A directory link (not a status-file hard
link) ensures dpkg's atomic replacement of `status` is immediately visible through
both paths. Normal startup does not re-mirror the raw bootstrap over this link.
Architecture configuration and initial Chariz/Havoc source entries are generated
by the host. Existing repositories and later user removals are respected.

After all checks, a release-bound `.kagura-runtime.json` marker is written. The
old bindfs is moved to a backup, the candidate is installed and `active.json` is
replaced atomically. Reported activation failures restore the previous runtime;
if restoration itself fails, the backup is retained in `RuntimeStaging` and an
error is shown. Interrupted/mismatched installations cannot boot. Old releases
remain on disk.

The next Continue uses the selected bootstrap, Sileo and apt. Guest app data and
existing mutable dpkg/configuration files are preserved. This is an overlay
update, not a clean reinstall or a rollback of the package database. Read-only
bootstrap symlinks are repointed; existing dpkg-owned regular files take priority.

For previously imported firmware or missing runtime directories, use
**Firmware → Run Setup**. No new ZIP is required. Setup failure leaves the
previous selection in place. **Recovery → Export Setup Log** exports `setup.log`,
including shell exit status or native validation failure. Passing setup does not
mean every package's dependencies are satisfiable, nor that GPG verification is
implemented; those are separate runtime capabilities.
The runtime marker's setup version is now 2; older environments require Run Setup
once to migrate their dpkg paths. This migration does not add package records or
claim that missing dependency providers have been installed.

SHA-256 verifies consistency, **not publisher authenticity**: import only trusted
firmware archives. Imported firmware does not execute during verification.

`Uninstall Firmware` clears the selection first, then permanently deletes all
imported releases, partial staging, the bindfs (including dpkg state and installed
packages), staged guest apps, guest data, apt staging and runtime caches after
confirmation. Signing credentials in Keychain are kept. Original ZIP/p12 input
files and host recovery logs are not removed. No firmware
is bundled in either Debug or Release. A new import is required before startup;
leftover staged guests cannot be launched without a selected firmware release.

## Repository metadata verification

Sileo verifies `Release.gpg` itself through `sh /var/jb/usr/bin/apt-key verify`.
KAGURA now handles that exact interface on the host side: the `sh` spawn is routed
to `kagura-gpgv-verify`, which loads the repository keyrings from
`etc/apt/trusted.gpg` and `etc/apt/trusted.gpg.d/*.gpg`, then runs the real
bootstrap `gpgv` in-process and forwards the `[GNUPG:]` status stream to the
caller. apt's own gpgv method is no longer reported as successful without
verification.

`gpgv` keeps process-global initialization state and cannot be entered twice in
one image. The apt payload therefore ships `gpgv1` … `gpgv16` copies with unique
install names; each verification loads the next copy. This preserves whole-repo
verification across multiple repositories and refreshes. The verifier returns
gpgv's real exit status and does not fabricate `GOODSIG`/`VALIDSIG`.

## Platform package records

Setup adds three records to the candidate dpkg status:

- `firmware` — the actual running iOS version (`27.0.1` on the test device).
  Sileo intentionally hides this virtual platform package from its installed
  list, but apt/dpkg dependency resolution can use it.
- `org.coolstar.sileo` — the payload version physically staged by KAGURA, so
  `essential` and packages depending on Sileo resolve.
- `mobilesubstrate` — a compatibility package exposing KAGURA's in-process
  `MSHookFunction`/`MSHookMessageEx`. It satisfies dependency metadata; tweak
  execution is limited to what KAGURA's in-process SpringBoard can load.

`libkrw0`, `libkrw0-plugin`, `libdimentio0` and `shshd` require kernel R/W or a
real jailbreak and are unregistered from the candidate environment (their files
are removed). `snaputil` remains installable because its `firmware` dependency is
now real; it may still fail at runtime if the operation needs privileges KAGURA
does not have. Missing package dependencies are no longer silently "satisfied" by
fake providers.

## Signing

Bootloader → Signing → Import p12. Empty passwords are supported. The previous
identity is replaced only after the new identity passes validation. Import
checks the certificate validity period, RSA private key and host provisioning
profile's team. It does not validate revocation or renew the host profile.

The p12 and password are stored in one device-only Keychain item, readable only
while unlocked. Removal deletes that item. Signing details show the subject,
team and expiration, never the password or private key.

Staged guest Mach-O files and apt payloads are re-signed using the imported
identity and certificate-bound designated requirements. Original firmware files
are not modified. Free-account restrictions still apply: importing a p12 does
not extend a seven-day profile, increase the three-app limit, or enable missing
entitlements. KAGURA itself still needs appropriate development signing and
`get-task-allow` for its existing in-process loading path.

Debug builds can retain the existing bundled-development-identity fallback.
Release builds require an imported identity. An expired identity or missing
runtime opens Bootloader rather than attempting to launch a guest.

## Tests

```sh
python3 Tools/tests/test-firmware.py
python3 Tools/tests/test-signing.py
```

The tests compile the production parsers with ASan/UBSan and use disposable
fixtures under `build/`. Signing tests do not use a developer's key or alter
Keychain. Device import and actual guest loading must also be tested on iOS.
