# BE6500 Manager 0.1.39.90 Diagnostic RC

**Target:** Xiaomi BE6500 RN02, MiWiFi 1.0.64, Windows 10/11 x64.

This is a **separate diagnostic pre-release** intended to investigate reports
from two distinct routers where temporary SSH activation did not open port 22.
The previous **0.1.39.89 RC** release is kept unchanged.

## Narrow changes

- Categorize HTTP status errors, numeric Xiaomi application codes and
  transport ambiguity after the *single existing* activation request.
- Do not interpret HTTP 200 / app code 0 as proof that SSH was started.
- Observe port 22 for the original bounded period; no retry or fallback exploit.
- Distinguish whether the expected one-shot local HTTP GET was observed,
  whether delivery from the local server finished, and whether SSH opened.
- Never record raw firmware response, embedded web token, login password,
  serial number, MAC, stage resource URL or diagnostic payload.
- Preserve confirmed host-key checks, SSH persistence, NAND/UBI operations,
  F19 RU/EN and conservative XMiR cleanup without alteration.

**Not proven:** An absent callback alone does not distinguish an HTTP endpoint
guard, Windows Firewall, routing/VLAN restrictions or remote command failure.
A refused HTTP/application response might still have had side effects; the
program observes port 22 without issuing another activation request.

## Safe tester procedure

1. Confirm this is your own RN02 / MiWiFi 1.0.64, in a trusted local network.
   Do not use this build on unrelated Xiaomi models.
2. Run the full extracted portable folder; keep the adjacent `_internal`.
3. Check model, firmware and port 22 in Manager. If SSH is already available,
   **do not** repeat temporary activation.
4. If SSH is closed, follow the normal warning and perform at most one
   explicitly confirmed activation attempt. Do not retry repeatedly after a
   refusal, timeout or unknown result.
5. Copy only the sanitized Manager progress/error lines into the issue.
   **Never** share root/admin passwords, SN, full MAC, web `stok`, leaked
   verifiers, raw JSON payloads or router configuration.
6. If the callback is missing, a firewall/network check may be useful,
   but do not reset firmware, change Mesh modes, or flash boot partitions
   solely because of that result.

## Offline validation

The diagnostic tests monkeypatch all transport, HTTP, localhost server,
time and SSH-port checks. No automated test touches any router. On Windows,
the existing clean portable builder runs tests and the packaged EXE self-test
before assembling the ZIP, and verifies its SHA-256 manifest.

GitHub Actions separately runs the full source tests on Linux (including
POSIX shell fixtures) and then packages the Windows pre-release. If any test
or package check fails, the pre-release is not published.
