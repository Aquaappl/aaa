# KAGURA

[English](README.md) | [日本語](README-jp.md)

> [!WARNING]
> **This repository is private. Do not share or distribute the source code
> outside the development team.**

KAGURA is an experimental iOS app that brings a rootless-style userspace and
package-management environment to non-jailbroken devices.

It runs inside the app's sandbox without modifying the system or injecting
code into the system SpringBoard.

## Getting Started

After installing KAGURA:

1. Open **Signing** and import your `.p12` certificate.
2. Open **Firmware** and import `firmware.zip`.
3. If needed, select **Run Setup**.
4. Select **Continue** to start KAGURA.

If you imported your certificate after importing the firmware, run **Setup**
again.

## Firmware and Known Issues

The firmware is shared only in the designated developer chat. It is a modified
copy of my development firmware and is provided for early testing only.

KAGURA may fail to start, and some apps or features may not work. Automatic
firmware signing inside KAGURA is currently unreliable. If you encounter an
issue, please contact me with the details.

For startup testing, you can also try signing the firmware binaries in advance
with the same signing identity used for KAGURA. **This workflow has not been
fully verified.**

## Overview

- A SpringBoard-style home screen for launching guest apps.
- Sileo, apt and dpkg integration for managing packages inside the sandbox.
- Compatibility work for selected tweaks and themes, including SnowBoard and Cylinder.
- An in-process execution bridge for command-line tools and scripts.

## Development Guidelines

- Create a new branch before starting development. Do not work directly on
  `main`.
- Share project files only in the designated developer chat. Do not distribute
  them outside the development team.
- Screenshots of KAGURA are welcome, but please check them carefully for
  sensitive information before sharing.
- Be mindful of what you write in source code comments, commit messages, and
  other project files. Avoid including private information or unnecessary
  personal remarks.

## About This Private Repository

The source code is kept private while development is ongoing. This gives me
space to continue working without the pressure of further criticism.

The source code will be released publicly when the time is right. Until then,
please respect the confidentiality of the project and help keep it ready for
its eventual release.

## Status

Under active development, targeting iOS 27 and later. Features and compatibility
are incomplete; stability issues remain.

This source distribution contains unsigned binary payloads. Running them requires
your own development signing identity. It has not been device-tested after
signature removal.

## License

[GNU AGPL v3.0 only](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md)
for bundled components.
