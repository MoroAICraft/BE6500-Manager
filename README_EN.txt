BE6500 ROOT & SSH MANAGER — 0.1.39.90 DIAGNOSTIC RC
Diagnostic build: safe HTTP/application result codes and one-shot callback evidence during temporary SSH activation. No new exploit method and no automatic retry.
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



NEW IN 0.1.39.83 RC — SAFE SSH HOST-KEY CREATION / REINSTALL
If the stock RSA host key is present and nonempty, the original verified
installation path remains unchanged. If it is empty or absent, Manager can
create a private RSA-2048 host key with the router's dropbearkey utility.
This requires explicit confirmation and verified root SSH on RN02 / 1.0.64.
The generated key is checked before an owned firewall include is registered.
Only Manager's protected /data directory is used. Stock /etc SSH files,
NVRAM, passwords and the running Dropbear daemon are not modified.
An unknown or occupied slot fails closed. A partial failure MUST be reviewed
before retrying. The new key may change SSH fingerprints after reboot;
verify the new fingerprint before trusting any connection.
Physical reboot persistence has NOT been verified for this new path yet.

ADDITIONAL FIELD FIXES 0.1.39.82 RC
Persistent SSH installation accepts confirmed ssh_en=0 or 1; temporary
activation may leave the flag at 0. NVRAM is never written by this mechanism.
All other boot, key and /data checks remain mandatory; errors name the failed
checked field. RU/EN cron installation supports safe root-owned crontab mode
variations (single link, owner-readable, no group/other write). The matching
removal guard is updated to the same policy. F19 payload is unchanged.
External hardware validation remains pending.

FIELD FIXES IN PRIOR 0.1.39.81 RC
Read-only NAND/UBI health checks use the UBI IDs observed on the router,
not hard-coded ubi0/ubi1 numbering. Missing/inconsistent evidence produces
an inconclusive result rather than claiming NAND hardware failure.
The /data free-space preflight now calculates a safe requirement from the
embedded payload, current root cron size and conservative UBIFS headroom.
If insufficient, it reports available/required KiB before writing anything.
Temporary, authenticated root SSH is sufficient to install RU/EN. Persistent
SSH is a separate optional Manager feature. These changes are not yet tested
on the external reporters' physical routers.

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

RU/EN DYNAMIC MESSAGE FIX — 0.1.39.84 RC
The shared LuCI g.js.htm template translates two stock dynamically inserted
notices: Dual WAN conflicts, and the Mesh 5 GHz Wi-Fi requirement. The Mesh
settings button label is translated only inside the corresponding prompt.
Chinese UI, click handlers, router settings, SSH/root, NAND, XMiR, cron, F19
and all other eight locale files are unchanged.
This applies to NEW installations only. Existing owned RU/EN deployments are
not overwritten; do not reinstall a working router just for testing.
Hardware browser verification with Dual WAN / Mesh is still pending.

NEW IN 0.1.39.85 RC — TARGETED DUAL WAN / QOS / VPN TRANSLATIONS
New RU/EN display translations for Dual WAN port configuration dialogs,
save/disable confirmations, progress, and QoS/VPN conflict messages.
Existing Mesh and Wi-Fi 5 GHz translations remain. Only text nodes in
the shared LuCI view change; routing, handlers and firmware are untouched.
The original Chinese UI is unchanged. Installed RU/EN is not auto-updated.
Actual dialog rendering on the router still requires confirmation.

MINI-FIX 0.1.39.85 RC FIX1 — LAN AGGREGATION HINT
Translated only the visible “Select two LAN ports for aggregation” hint
(and the Russian equivalent). No networking logic or other modules changed.

CHANGES IN 0.1.39.86 RC — DISPLAY TEXT ONLY
Translated the upstream-IP conflict notice, Internet setup dialog,
empty WAN routing rules state; shortened the Mesh action to Settings.
RU/EN only, no stock Chinese or router actions were changed.
New translations require a fresh RU/EN installation; real-router
verification remains pending.

CHANGES IN 0.1.39.87 RC — DISPLAY TEXT ONLY
Narrow translations for WAN/LAN hints, IPv6 disabled status, and two VPN help lines.
All Manager functions, network handlers, and F19 startup are unchanged.
The builder does not update an existing router installation; a new RU/EN installation is required.

CHANGES IN 0.1.39.88 RC — DROPBEAR RELEASE GUARD RECOGNITION
Only the read-only, strict recognition of the stock Dropbear release/ssh_en guard is broadened.
Accepts equivalent POSIX spellings with line-wrapped then, reversed OR operands, or inline return 0.
Unknown or ambiguous scripts still block persistent SSH installation before any writes.
No stock Dropbear script, SSH key, NVRAM or firewall setting is changed by this probe.
The established RU/EN, F19, NAND, XMiR and persistent-SSH write paths are unchanged.

CHANGES IN 0.1.39.89 RC — DROPBEAR XXXXXX VARIANT
Recognize the owner-observed exact ssh_en != 1 OR channel == "XXXXXX" guard with return 0.
Keep this case distinct from the ordinary release guard. Unknown variants remain blocked.
Root verification, boot ownership, firewall and /data guards remain unchanged; no NVRAM edits.
RU/EN, F19, NAND, XMiR, and all other Manager functions remain unchanged.
