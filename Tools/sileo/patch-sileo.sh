#!/bin/bash
# Apply the KAGURA patches to an upstream Sileo checkout.
#
# The patched tree is the build input for Tools/sileo/package-sileo.sh. It deliberately lives
# outside /tmp: the OS clears /tmp, and losing the tree means losing every patch with it, which is
# exactly what happened once. Everything below is idempotent, so re-running is safe.
set -euo pipefail

SRC=${SILEO_SRC:-$HOME/Library/Developer/sileo-src/Sileo-main}
BUILD=${SILEO_BUILD:-$HOME/Library/Developer/sileo-build}

if [ ! -d "$SRC/Sileo.xcodeproj" ]; then
    cat >&2 <<MSG
no Sileo checkout at $SRC
fetch it with:
  mkdir -p "$(dirname "$SRC")"
  curl -sL https://codeload.github.com/Sileo/Sileo/zip/refs/heads/main | tar -x -C "$(dirname "$SRC")"
MSG
    exit 1
fi

python3 - "$SRC" <<'PY'
import os, re, sys

src = sys.argv[1]
patched = []


def patch(rel, old, new):
    """Replace one exact anchor in Sileo/src/<rel>."""
    path = os.path.join(src, rel)
    text = open(path).read()
    if new in text:
        print("already patched:", rel)
        return
    n = text.count(old)
    if n != 1:
        raise SystemExit("anchor mismatch in %s (found %d, expected 1)" % (rel, n))
    open(path, "w").write(text.replace(old, new, 1))
    patched.append(rel)
    print("patched:", rel)


def patch_regex(rel, pattern, build, marker):
    """Replace a regex anchor, where the replacement needs the captured indentation."""
    path = os.path.join(src, rel)
    text = open(path).read()
    if marker in text:
        print("already patched:", rel)
        return
    new, n = re.subn(pattern, build, text, flags=re.M)
    if n != 1:
        raise SystemExit("regex anchor mismatch in %s (matched %d)" % (rel, n))
    open(path, "w").write(new)
    patched.append(rel)
    print("patched:", rel)


# 1. Keep the Evander cache and the Sileo database in the real app container.
#
#    DatabaseManager opens the database through libsqlite3, whose internals this process cannot
#    interpose, so a /var/jb prefixed path is simply unopenable. Everything apt/dpkg related keeps
#    using CommandPath.
patch('Sileo/AppDelegate.swift',
      '''        EvanderNetworking.CACHE_FORCE = .libraryDirectory
        let prefix = CommandPath.prefix
        let old = EvanderNetworking._cacheDirectory
        EvanderNetworking._cacheDirectory = URL(fileURLWithPath: prefix + old.path)
        if prefix != "" && old.dirExists {
            deleteFileAsRoot(old)
        }''',
      '''        EvanderNetworking.CACHE_FORCE = .libraryDirectory
        // Keep the cache and the database under the real app container: the database is opened
        // through libsqlite3 and the in-process host cannot interpose there, so a /var/jb prefixed
        // path is unopenable. Everything apt and dpkg related still goes through CommandPath.
        _ = CommandPath.prefix''')

# 2. uint is no longer pulled in transitively.
patch('Sileo/Backend/C Contrib/dpkgversion.h',
      '#include <stdio.h>',
      '''#include <stdio.h>
#include <sys/types.h>''')

# 3. With a constant haystack clang folds strrchr into memrchr, which Darwin does not provide.
patch('Sileo/Backend/C Contrib/dpkgversion.c',
      '''        if (!(isdigit(character) || isalpha(character) || strrchr(".-+~:", character))) {''',
      '''        if (!(isdigit(character) || isalpha(character) ||
              character == '.' || character == '-' || character == '+' ||
              character == '~' || character == ':')) {''')

# 4. A refresh that fails validation for one repository must not delete the index.
#
#    The destination is CommandPath.lists, i.e. the same directory and file names apt uses, so
#    deleting it wiped the index apt had just written and every package then looked installable.
patch_regex('Sileo/Backend/Repo Manager/RepoManager.swift',
            r'^(\s*)deleteFileAsRoot\(packagesFileDst\)$',
            lambda m: (m.group(1) + '// A refresh that fails validation for one repository must not delete the index\n'
                       + m.group(1) + '// apt just wrote: the destination is the same file apt reads.\n'
                       + m.group(1)
                       + 'log("Keeping the previously stored \\(packagesFileDst.lastPathComponent): the new download did not validate.", type: .warning)'),
            'Keeping the previously stored')

# 5. The preflight directory must exist before anything writes into it.
#
#    It is deleted and re-created with spawned rm/mkdir, and under the host's exec bridge a spawned
#    child does not necessarily finish before this thread writes, which surfaces as an alert about
#    a folder that "does not exist".
patch('Sileo/Backend/Dependency Resolver/DependencyResolverAccelerator.swift',
      '''        spawnAsRoot(args: [CommandPath.chmod, "-R", "0755", CommandPath.sileolists])
        #endif
    }''',
      '''        spawnAsRoot(args: [CommandPath.chmod, "-R", "0755", CommandPath.sileolists])
        #endif
        // Everything below writes <prefix>/<name>_Packages, so the prefix has to exist first, and
        // the rm/mkdir pair above is only spawned. Re-create it here instead of assuming it ran.
        if !FileManager.default.fileExists(atPath: CommandPath.sileolists) {
            try? FileManager.default.createDirectory(atPath: CommandPath.sileolists,
                                                     withIntermediateDirectories: true)
        }
        SileoRefreshDiag("accelerator init prefix=\\(CommandPath.sileolists) exists=\\(FileManager.default.fileExists(atPath: CommandPath.sileolists))")
    }''')

patch('Sileo/Backend/Dependency Resolver/DependencyResolverAccelerator.swift',
      '''            do {
                try sourcesData.append(to: newSourcesFile.aptUrl)
            } catch {
                throw error
            }''',
      '''            do {
                try sourcesData.append(to: newSourcesFile.aptUrl)
            } catch {
                let parent = newSourcesFile.deletingLastPathComponent()
                SileoRefreshDiag("accelerator write FAILED url=\\(newSourcesFile.aptUrl.path) parent=\\(parent.path) parentExists=\\(FileManager.default.fileExists(atPath: parent.path)) err=\\(error.localizedDescription)")
                throw error
            }''')

# 6. Append the preflight stubs with the stdio functions.
#
#    The atomic write in Foundation does not land in the mapped tree here and reports the failure
#    as a missing folder ("The folder ... doesn't exist."), while the guest's own imports of the
#    stdio functions are redirected, so write with those and report errno on failure.
patch('Sileo/Backend/Extensions/Data+Extensions.swift',
      '''         if let handle = FileHandle(forWritingAtPath: fileURL.path) {
             defer {
                 handle.closeFile()
             }
             handle.seekToEndOfFile()
             handle.write(self)
         }
         else {
             try write(to: fileURL, options: .atomic)
         }''',
      '''         let path = fileURL.aptPath
         guard let handle = fopen(path, "ab") else {
             throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [
                 NSLocalizedDescriptionKey: "Could not open \\(path) for append (errno \\(errno))"
             ])
         }
         defer { fclose(handle) }
         let bytes = [UInt8](self)
         if fwrite(bytes, 1, bytes.count, handle) != bytes.count {
             throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [
                 NSLocalizedDescriptionKey: "Could not append \\(bytes.count) bytes to \\(path) (errno \\(errno))"
             ])
         }''')

# 7. Pass the preflight lists directory to apt as an absolute path.
#
#    It used to be the relative "sileolists/", which makes apt's result depend on its working
#    directory; under the in-process bridge that directory is not the app container.
for rel in ['Sileo/Backend/APT Wrapper/APTWrapper.swift',
            'Sileo/Backend/APT Wrapper/APTJsonParser.swift']:
    patch(rel,
          '"-oDir::State::lists=sileolists/",',
          '"-oDir::State::lists=\\(CommandPath.sileolists)/",')

# 8. Refresh diagnostics.
#
#    The guest is driven headless by the host, so what the refresh reached is written where the
#    host can read it back (Documents/sileo-refresh.log). Temporary, but it is what identified both
#    the stub codec libraries and the preflight write.
patch('Sileo/Backend/Repo Manager/RepoManager.swift',
      '''                        let (shouldSkip, hash) = self.ignorePackages(repo: repo, packagesURL: packagesFile.url, type: succeededExtension, destinationPath: packagesFileDst, hashtype: hashToSave)
                        skipPackages = shouldSkip''',
      '''                        let (shouldSkip, hash) = self.ignorePackages(repo: repo, packagesURL: packagesFile.url, type: succeededExtension, destinationPath: packagesFileDst, hashtype: hashToSave)
                        skipPackages = shouldSkip
                        SileoRefreshDiag("dl repo=\\(repo.repoURL) ext=\\(succeededExtension) file=\\(packagesFile.name) hashes=\\(releaseFileContainsHashes) valid=\\(isPackagesFileValid) types=\\(supportedHashTypes.map { $0.0.rawValue }) skip=\\(skipPackages)")''')

patch('Sileo/Backend/Repo Manager/RepoManager.swift',
      '''                                    log("Could not decompress packages from \\(repo.repoURL) (\\(succeededExtension)): \\(error.localizedDescription)", type: .error)''',
      '''                                    log("Could not decompress packages from \\(repo.repoURL) (\\(succeededExtension)): \\(error.localizedDescription)", type: .error)
                                    SileoRefreshDiag("decompress FAILED ext=\\(succeededExtension) err=\\(error)")''')

patch('Sileo/Backend/Repo Manager/RepoManager.swift',
      '''                                repo.packageDict = PackageListManager.readPackages(repoContext: repo, packagesFile: packagesFile.url)''',
      '''                                repo.packageDict = PackageListManager.readPackages(repoContext: repo, packagesFile: packagesFile.url)
                                SileoRefreshDiag("parsed repo=\\(repo.repoURL) count=\\(repo.packageDict.count)")''')

patch('Sileo/Backend/Decompression/ZSTD.swift',
      '''        let ret = decompressZst(fin, fout)
        if (ret == 0) {
            return .success(destinationURL)
        } else {
            return .failure(ZSTDError(error: ret))
        }''',
      '''        let ret = decompressZst(fin, fout)
        SileoRefreshDiag("zst ret=\\(ret) path=\\(path.path) size=\\((try? FileManager.default.attributesOfItem(atPath: path.path))?[.size] ?? -1)")
        if (ret == 0) {
            return .success(destinationURL)
        } else {
            return .failure(ZSTDError(error: ret))
        }''')

patch('Sileo/Backend/Decompression/ZSTD.swift',
      '''        guard let fin = fopen(path.path, "rb") else { return .failure(.fileLoad) }''',
      '''        guard let fin = fopen(path.path, "rb") else {
            SileoRefreshDiag("zst fopen FAILED errno=\\(errno) path=\\(path.path)")
            return .failure(.fileLoad)
        }''')

patch('Sileo/Backend/Decompression/ZSTD.swift',
      '''        guard let fout = fopen(destinationURL.path, "wb") else { return .failure(.fileLoad) }''',
      '''        guard let fout = fopen(destinationURL.path, "wb") else {
            SileoRefreshDiag("zst fopen(w) FAILED errno=\\(errno) path=\\(destinationURL.path)")
            return .failure(.fileLoad)
        }''')

patch_regex('Sileo/Backend/Decompression/XZ.swift',
            r'^(\s*)let ret = decompressXz\([^\n]*\)\n',
            lambda m: (m.group(1) + 'let ret = decompressXz(infile, fout, type.rawValue)\n'
                       + m.group(1)
                       + 'SileoRefreshDiag("xz ret=\\(ret) path=\\(path.path) size=\\((try? FileManager.default.attributesOfItem(atPath: path.path))?[.size] ?? -1)")\n'),
            'xz ret=')

# The helper the diagnostics above call.
path = os.path.join(src, 'Sileo/Backend/Repo Manager/RepoManager.swift')
text = open(path).read()
if 'func SileoRefreshDiag' not in text:
    text += '''
// KAGURA diagnostic hook: the guest runs headless under the host, so the refresh state that would
// otherwise only be visible in the refresh UI is written where it can be read back
// (Documents/sileo-refresh.log). Temporary; drop it once the payload is trusted.
func SileoRefreshDiag(_ message: String) {
    let url = FileManager.default.documentDirectory.appendingPathComponent("sileo-refresh.log")
    let line = message + "\\n"
    if let handle = try? FileHandle(forWritingTo: url) {
        handle.seekToEndOfFile()
        handle.write(line.data(using: .utf8)!)
        try? handle.close()
    } else {
        try? line.write(to: url, atomically: true, encoding: .utf8)
    }
}
'''
    open(path, 'w').write(text)
    patched.append('Sileo/Backend/Repo Manager/RepoManager.swift (diagnostic helper)')
    print('patched: RepoManager.swift diagnostic helper')

print("patched %d site(s)" % len(patched))
PY

# 9. Alderis is an SPM dependency, so its checkout only exists after the first resolve. UIKit 26
#    declares UIViewController.tab, which the picker's private `tab` property would override
#    illegally.
# the checkout layout varies with the package version, so locate the file rather than assume it
ALDERIS=$(find "$BUILD/SourcePackages/checkouts/Alderis" -name ColorPickerInnerViewController.swift 2>/dev/null | head -1)
if [ -z "$ALDERIS" ]; then ALDERIS="$BUILD/SourcePackages/checkouts/Alderis/Sources/Alderis/ColorPickerInnerViewController.swift"; fi
if [ -e "$ALDERIS" ]; then
    # the package checkout is read-only
    chmod u+w "$ALDERIS" 2>/dev/null || true
    python3 - "$ALDERIS" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path).read()
if 'alderisTab' in text:
    print("already patched: Alderis ColorPickerInnerViewController.swift")
    raise SystemExit(0)
# Exactly two sites belong to the property: the declaration and the one assignment. Everything
# else named `tab` is a local binding (for (i, tab) in tabs, let tab = ..., a parameter) and has to
# keep its name.
text = re.sub(r'\bvar tab: ColorPickerTab\b', 'var alderisTab: ColorPickerTab', text)
text = re.sub(r'(?m)^(\s*)tab(\s*)=', r'\1alderisTab\2=', text)
n = text.count('alderisTab')
if n != 2:
    raise SystemExit("Alderis anchor mismatch (%d occurrence(s), expected 2)" % n)
open(path, 'w').write(text)
print("patched: Alderis ColorPickerInnerViewController.swift (%d sites)" % n)
PY
else
    echo "note: $ALDERIS not present yet - resolve packages first, then run this script again" >&2
fi

python3 "$(dirname "$0")/patch-appex-sileo.py" "$SRC"
