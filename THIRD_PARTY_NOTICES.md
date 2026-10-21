# Third-party notices

KAGURA is `AGPL-3.0-only`. It contains, links against, or ships the components
below. This file is a summary; the authoritative license texts are in the
upstream projects and, for the bootstrap, in its own `/usr/share/doc` tree.

## Linked into the KAGURA binary

| Component | License | Source |
| --- | --- | --- |
| LiveContainer (in-process guest runtime under `Sources/LC/`) | AGPL-3.0 | https://github.com/LiveContainer/LiveContainer |
| fishhook (`Sources/fishhook.c`) | BSD-3-Clause | https://github.com/facebook/fishhook |
| litehook (`Sources/litehook/`) | see upstream | https://github.com/Lakr233/litehook |
| SwiftNIO (`swift-nio`) | Apache-2.0 | https://github.com/apple/swift-nio |
| SwiftNIO SSH (`swift-nio-ssh`) | Apache-2.0 | https://github.com/apple/swift-nio-ssh |
| Swift Crypto (`swift-crypto`) | Apache-2.0 | https://github.com/apple/swift-crypto |
| `mach_excServer.c` | Apple sample code terms | Apple Developer documentation |

## Shipped as payload

Montserrat Alternates Light (300) and Regular (400) are bundled in
`Resources/Fonts` under the SIL Open Font License 1.1. The full license and
copyright notice are included in `Resources/Fonts/OFL.txt`.
Source: https://github.com/google/fonts/tree/main/ofl/montserratalternates

| Component | License | Source |
| --- | --- | --- |
| Sileo (`Resources/SileoPayload`) | GPL-3.0 | https://github.com/Sileo/Sileo |
| LNPopupController (linked into Sileo) | MIT | https://github.com/LeoNatan/LNPopupController |
| apt (`Resources/APTPayload`) | GPL-2.0-or-later | https://salsa.debian.org/apt-team/apt |
| dpkg (`KGTools`, `Resources/APTPayload`) | GPL-2.0-or-later | https://salsa.debian.org/dpkg-team/dpkg |
| dash (`KGTools`) | BSD-3-Clause | http://gondor.apana.org.au/~herbert/dash/ |
| bash (`Resources/BashPayload`) | GPL-3.0-or-later | https://www.gnu.org/software/bash/ |
| GNU readline (`Resources/BashPayload`) | GPL-3.0-or-later | https://tiswww.case.edu/php/chet/readline/rltop.html |
| GNU history (`Resources/BashPayload`) | GPL-3.0-or-later | https://tiswww.case.edu/php/chet/readline/history.html |
| ncursesw (`Resources/BashPayload`) | MIT-style (X11) | https://invisible-island.net/ncurses/ |
| zstd (`libzstd`, `libzstdsbh`) | BSD-3-Clause OR GPL-2.0 | https://github.com/facebook/zstd |
| liblzma / xz (`liblzma`, `liblzmasbh`) | 0BSD | https://tukaani.org/xz/ |
| libiosexec | BSD-2-Clause | https://github.com/ProcursusTeam/libiosexec |
| busybox (`Resources/LinuxBinaries`) | GPL-2.0 | https://busybox.net/ |
| gpgv (`Resources/APTPayload`) | GPL-3.0-or-later | https://gnupg.org/ |
| libassuan (`Resources/APTPayload`) | LGPL-2.1-or-later | https://gnupg.org/related_software/libassuan/ |
| libnpth (`Resources/APTPayload`) | LGPL-2.1-or-later | https://gnupg.org/related_software/npth/ |

## Procursus rootless bootstrap

`Resources/ProcursusBootstrap` is not part of this repository; users supply it.
It aggregates many packages (shells, coreutils, `libc`, `dpkg`, `apt`, and
their dependencies) and carries its own license files. Redistributing a
bootstrap means redistributing those packages, so keep the bootstrap's
`/usr/share/doc` and license metadata intact and follow the terms of the
individual packages.

## Sileo modifications

KAGURA patches Sileo at build time. The patch set and the packaging script live
in `Tools/sileo/` and are the corresponding source for the modified Sileo
payload, together with the upstream Sileo release named in
`Tools/sileo/README.md`. If you redistribute `Resources/SileoPayload`, keep
those scripts and this notice with it.
