"""Private RSA host-key generation for BE6500 Manager persistent SSH.

Used ONLY when the stock RSA host-key path was confirmed missing or empty.
Does not mutate /etc, NVRAM, running Dropbear, unrelated UCI or partitions.
The older copy-of-stock-key installation path is intentionally unchanged.
"""
from __future__ import annotations

from .core import SafetyError

# Exact controlled script, with fixed internal paths, no user data interpolated.
# Check old observed condition again before making a private staging directory.
# A partially generated private key is removed only from a stage created by
# this invocation. Successful staging is renamed to /data/be6500_ssh before
# enabling our dedicated firewall UCI section, to avoid publishing bad keys.
_TEMPLATE = r'''set -eu
umask 077
[ "$(id -u)" = 0 ] || exit 11
[ -f /etc/config/firewall ] && [ ! -L /etc/config/firewall ] || exit 12
for x in uci cp cmp mkdir chmod sha256sum awk sh stat mv rm rmdir dropbearkey df cat; do
  command -v "$x" >/dev/null 2>&1 || exit 13
done
__STOCK_KEY_GUARD__
[ ! -e /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ] || exit 21
[ ! -e /data/be6500_ssh.pending ] && [ ! -L /data/be6500_ssh.pending ] || exit 22
if uci -q get firewall.be6500_ssh >/dev/null 2>&1; then exit 23; fi
pending=$(uci -q changes firewall 2>/dev/null) || exit 24
[ -z "$pending" ] || exit 24
# Same recognised persistent writable UBIFS backing as the stock-key path.
mount_ok=$(LC_ALL=C awk '$2=="/data" {
 count++
 if (($1=="ubi1_1" || $1=="ubi1:cfg" || $1=="/dev/ubi1_1") &&
     $3=="ubifs" && $4 ~ /(^|,)rw(,|$)/ && $4 !~ /(^|,)ro(,|$)/) ok=1
 else ok=0
} END {if (count==1 && ok==1) print "yes"; else print "no"}' /proc/mounts)
[ "$mount_ok" = yes ] || exit 25
# Small safety margin for generating the key and copying our files; do not
# require 4 MiB just for a private RSA key, but fail on ambiguous df output.
free_kib=$(df -k /data 2>/dev/null | awk 'END{print $(NF-2)}') || exit 26
case "$free_kib" in ''|*[!0-9]*) exit 26;; esac
[ "$free_kib" -ge 128 ] || exit 26
mkdir -m 700 /data/be6500_ssh.pending || exit 27
stage_owned=yes
cleanup_stage() {
 [ "$stage_owned" = yes ] || return 0
 [ -d /data/be6500_ssh.pending ] && [ ! -L /data/be6500_ssh.pending ] || return 0
 [ "$(stat -c '%a:%u:%g' /data/be6500_ssh.pending 2>/dev/null)" = 700:0:0 ] || return 0
 for f in dropbear_rsa_host_key firewall.original start_ssh.sh; do
  p=/data/be6500_ssh.pending/$f
  if [ -f "$p" ] && [ ! -L "$p" ] &&
     [ "$(stat -c '%u:%g:%h' "$p" 2>/dev/null)" = 0:0:1 ]; then
    rm "$p" 2>/dev/null || :
  fi
 done
 rmdir /data/be6500_ssh.pending 2>/dev/null || :
}
trap 'cleanup_stage' 0
trap 'exit 99' 1 2 3 15
# RSA-2048. Never show key bytes, public key or fingerprint in the log.
dropbearkey -t rsa -s 2048 -f /data/be6500_ssh.pending/dropbear_rsa_host_key >/dev/null 2>&1 || exit 28
[ -f /data/be6500_ssh.pending/dropbear_rsa_host_key ] &&
[ -s /data/be6500_ssh.pending/dropbear_rsa_host_key ] &&
[ ! -L /data/be6500_ssh.pending/dropbear_rsa_host_key ] || exit 29
chmod 600 /data/be6500_ssh.pending/dropbear_rsa_host_key || exit 29
[ "$(stat -c '%a:%u:%g:%h' /data/be6500_ssh.pending/dropbear_rsa_host_key 2>/dev/null)" = 600:0:0:1 ] || exit 29
dropbearkey -y -f /data/be6500_ssh.pending/dropbear_rsa_host_key >/dev/null 2>&1 || exit 29
# Keep an original firewall config copy for diagnostics; never rewrite it.
cp /etc/config/firewall /data/be6500_ssh.pending/firewall.original || exit 30
chmod 600 /data/be6500_ssh.pending/firewall.original || exit 30
[ -f /data/be6500_ssh.pending/firewall.original ] &&
[ ! -L /data/be6500_ssh.pending/firewall.original ] &&
[ "$(stat -c '%a:%u:%g:%h' /data/be6500_ssh.pending/firewall.original 2>/dev/null)" = 600:0:0:1 ] || exit 30
cmp -s /etc/config/firewall /data/be6500_ssh.pending/firewall.original || exit 30
cat > /data/be6500_ssh.pending/start_ssh.sh <<'BE6500_BOOT_SCRIPT_END'
__BOOT_SCRIPT__BE6500_BOOT_SCRIPT_END
chmod 700 /data/be6500_ssh.pending/start_ssh.sh || exit 31
sh -n /data/be6500_ssh.pending/start_ssh.sh >/dev/null 2>&1 || exit 31
sum=$(sha256sum /data/be6500_ssh.pending/start_ssh.sh | awk '{print $1}') || exit 31
[ "$sum" = '__SCRIPT_SHA__' ] || exit 31
# Verify no one used our dedicated slot during staging.
[ ! -e /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ] || exit 32
if uci -q get firewall.be6500_ssh >/dev/null 2>&1; then exit 32; fi
pending=$(uci -q changes firewall 2>/dev/null) || exit 32
[ -z "$pending" ] || exit 32
mv /data/be6500_ssh.pending /data/be6500_ssh || exit 33
stage_owned=no
# A race with an unexpectedly created destination must never activate UCI.
[ -d /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ] &&
[ -f /data/be6500_ssh/start_ssh.sh ] &&
[ -f /data/be6500_ssh/dropbear_rsa_host_key ] &&
[ ! -L /data/be6500_ssh/dropbear_rsa_host_key ] &&
[ -f /data/be6500_ssh/firewall.original ] || exit 33
uci set firewall.be6500_ssh=include
uci set firewall.be6500_ssh.type=script
uci set firewall.be6500_ssh.path=/data/be6500_ssh/start_ssh.sh
uci set firewall.be6500_ssh.enabled=1
uci commit firewall
[ "$(uci -q get firewall.be6500_ssh)" = include ] || exit 34
[ "$(uci -q get firewall.be6500_ssh.path)" = /data/be6500_ssh/start_ssh.sh ] || exit 35
[ "$(uci -q get firewall.be6500_ssh.type)" = script ] || exit 36
[ "$(uci -q get firewall.be6500_ssh.enabled)" = 1 ] || exit 37
printf 'INSTALLED|1\n'
'''


def generated_install_command(stock_state: str, boot_script: str, script_sha: str) -> str:
    """Construct one of two fixed scripts. No user-provided shell input allowed."""
    if stock_state == 'empty':
        guard = ('[ -f /etc/dropbear/dropbear_rsa_host_key ] && '
                 '[ ! -L /etc/dropbear/dropbear_rsa_host_key ] && '
                 '[ ! -s /etc/dropbear/dropbear_rsa_host_key ] || exit 20')
    elif stock_state == 'missing':
        guard = ('[ ! -e /etc/dropbear/dropbear_rsa_host_key ] && '
                 '[ ! -L /etc/dropbear/dropbear_rsa_host_key ] || exit 20')
    else:
        raise SafetyError('Недопустимый исходный тип штатного RSA-ключа.')
    if not (boot_script.startswith('#!/bin/sh\n') and
            boot_script.count('/data/be6500_ssh/dropbear_rsa_host_key') == 1 and
            len(script_sha) == 64 and all(c in '0123456789abcdef' for c in script_sha)):
        raise SafetyError('Встроенный механизм SSH не прошёл контроль структуры.')
    return (_TEMPLATE.replace('__STOCK_KEY_GUARD__', guard)
            .replace('__BOOT_SCRIPT__', boot_script)
            .replace('__SCRIPT_SHA__', script_sha))
