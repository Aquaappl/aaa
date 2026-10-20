#pragma once

// Registers the in-process replacements for apt's acquire methods
// (/var/jb/usr/libexec/apt/methods/{http,https,file,copy,gpgv}). apt starts each method with
// fork+exec; the exec bridge turns those into in-process programs, and these implementations
// speak apt's acquire protocol on fd 0/1 exactly like the bootstrap binaries would.
void SBHAPTMethodsInstall(void);
