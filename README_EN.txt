BE6500 ROOT & SSH MANAGER — 0.1.39.80 RC
Xiaomi BE6500 RN02 / MiWiFi 1.0.64 · Windows 10/11 x64.

Preserves full F19 SSH/root interface and unchanged root-password logic:
original/custom passwords, recovery, show/hide checkboxes, persistent SSH.
Read-only NAND/UBI health check. Two RU/EN buttons: Install and Remove.
First Additional button: Remove XMiR Patcher leftovers.

BUILT-IN RU/EN v11
Installation no longer asks for an owner's project ZIP or downloads resources.
Nine exactly verified localization payloads and a F19-corrected startup script
are embedded in the application source bundle. All hashes are checked before
any router access. Original private 9L/9AA/9AB/9AD/9AE source archives,
config backups, credentials, SN and personal logs are not included.

FACTORY RN02 / 1.0.64 SUPPORT (OFFLINE-VALIDATED)
With SSH/root and the stock LuCI internal languages section, Manager accepts
missing Russian and/or English options as a valid factory configuration.
After all read-only stock-template checks succeed it creates a small ownership
marker in its own /data directory, then adds ONLY missing options via UCI.
Existing correct RU/EN options are preserved, unknown values cause refusal.
At startup the F19 script may restore only its previously-added language
options if a volatile /etc was reset. During uninstall, after turning off
our cron line, Manager removes only the options it originally added.
It never overwrites stock WEB templates, firmware, firewall or SSH/root.
The LuCI configuration file may be updated through UCI for language options.

This remains a RELEASE CANDIDATE: exact web-template hashes and boot/cron
checks are mandatory. A firmware variant with mismatched templates or section
structure is rejected safely. Offline simulations do NOT substitute for
installation on a physically untouched RN02. Perform real hardware testing
before public release.

REMOVAL
Select Chinese (Simplified) in the router's own web UI first.
Only Manager-owned cron and persistent /data files can be removed, with
protected checks. Active RAM mounts are left intact until a user-initiated
normal router reboot. The new uninstall flow has not yet been hardware tested.

XMIR
Additional -> Remove XMiR Patcher leftovers. Known inactive files only
may be quarantined if their exact SHA-256 matches. Active/unknown XMiR
is not removed. This is not a complete XMiR uninstaller.

BUILD
Extract the source kit and run WINDOWS_BUILD.cmd on 64-bit Windows.
One-time Internet is needed only for the build environment; no system Python
installation. The release folder will contain a portable EXE folder AND its
ZIP copy; the portable application runs offline without installation.
Do not distribute widely until verified on actual hardware.
