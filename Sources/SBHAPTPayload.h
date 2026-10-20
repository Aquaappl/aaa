#pragma once

// Registers the real apt-get / apt (shipped in Resources/APTPayload as in-process dylibs) with
// the exec bridge, so spawning either path runs it inside the host process instead of a denied
// posix_spawn. Safe to call more than once.
void SBHAPTPayloadInstall(void);

// Development probe: runs `apt-get --version` through the bridge and writes the captured output
// to sbhost.log. Enabled with SBHOST_APT_PROBE=1.
void SBHAPTPayloadProbe(void);
