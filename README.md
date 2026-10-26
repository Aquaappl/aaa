# KAGURA

[English](README.md) | [日本語](README-jp.md)

KAGURA is an experimental iOS app that brings a rootless-style userspace and
package-management environment to non-jailbroken devices.

It runs inside the app's sandbox without modifying the system or injecting
code into the system SpringBoard.

## Overview

- A SpringBoard-style home screen for launching guest apps.
- Sileo, apt and dpkg integration for managing packages inside the sandbox.
- Compatibility work for selected tweaks and themes, including SnowBoard and Cylinder.
- An in-process execution bridge for command-line tools and scripts.

## Status

Under active development, targeting iOS 27 and later. Features and compatibility
are incomplete; stability issues remain.

This source distribution contains unsigned binary payloads. Running them requires
your own development signing identity. It has not been device-tested after
signature removal.

## License

[GNU AGPL v3.0 only](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md)
for bundled components.

Copyright (C) 2026 amania.
