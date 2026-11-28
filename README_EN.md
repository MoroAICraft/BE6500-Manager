# BE6500 Root & SSH Manager

**Xiaomi BE6500 RN02 · MiWiFi 1.0.64 · Windows 10/11 x64**

A portable SSH/root manager with embedded Russian and English localization of the router web UI, including help texts and contextual tips. Source version **0.1.39.89 RC**.

It provides SSH/root access checks, serial-derived or custom root password workflows, root-password recovery, persistent SSH management, read-only NAND/UBI metadata diagnostics, installation and cautious removal of the embedded RU/EN overlay, and detection and limited quarantine of known inactive XMiR Patcher leftovers.

**0.1.39.89 RC:** Persistent SSH preflight recognizes both the confirmed `release` and `XXXXXX` Dropbear guard forms, while continuing to reject unrecognized conditions. 191 automated tests passed; the fix still requires on-device confirmation.

## Running the application

Download a verified Windows portable release ZIP from GitHub Releases when available. Extract the whole directory and run `BE6500_RN02_1.0.64_Manager.exe`; the built application needs no system Python installation.

## Building from source

On Windows 10/11 x64, run `WINDOWS_BUILD.cmd` from the source directory. The first build requires Internet access to download build tools. The builder produces a folder and an equivalent portable ZIP in `release/`.

Run unit tests with `python -m unittest discover -s tests -q`; POSIX shell fixture tests run on Linux and are skipped on Windows.

**Release candidate caveat:** installation on an untouched physical RN02 with firmware 1.0.64, and the updated uninstaller on physical hardware, have not yet been demonstrated. Operations safely stop on unrecognized states.

No device-specific configs, project backups, credentials, private keys, or real-user logs belong in this repository. See [README_RU.txt](README_RU.txt) and [third-party source/rights notes](docs/SOURCES.md). Embedded translated Xiaomi-origin UI resources require a distribution-rights review before the repository becomes public.
