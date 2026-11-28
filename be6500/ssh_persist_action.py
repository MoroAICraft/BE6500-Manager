"""Minimal reversible boot persistence for confirmed Xiaomi BE6500 RN02/1.0.64.

Install uses only a dedicated UCI firewall include and fixed private files in
/data/be6500_ssh. No stock init-script edits, NVRAM writes, or firmware changes.
No reboot or firewall restart is performed. Verification after reboot is separate.
"""
from __future__ import annotations
import hashlib
from .core import SafetyError
from .ssh_persistence import inspect_ssh_boot
from .ssh_key_generation_v83 import generated_install_command

DIR = '/data/be6500_ssh'
SCRIPT_PATH = DIR + '/start_ssh.sh'
KEY_PATH = DIR + '/dropbear_rsa_host_key'
BACKUP_PATH = DIR + '/firewall.original'
SECTION = 'firewall.be6500_ssh'

# Using the saved key directly (-r) avoids changes to stock init scripts and
# to the ephemeral /etc/dropbear directory at boot. Never overwrite the key.
BOOT_SCRIPT = '''#!/bin/sh
# BE6500 Manager RN02 1.0.64 - owned, private firewall include.
umask 077
KEY=/data/be6500_ssh/dropbear_rsa_host_key
[ -f "$KEY" ] && [ -s "$KEY" ] && [ ! -L "$KEY" ] || exit 1
command -v pidof >/dev/null 2>&1 || exit 1
if pidof dropbear >/dev/null 2>&1; then
    exit 0
fi
[ -x /usr/sbin/dropbear ] || exit 1
/usr/sbin/dropbear -r "$KEY" -p 22
'''
SCRIPT_SHA = hashlib.sha256(BOOT_SCRIPT.encode('ascii')).hexdigest()

# These commands have no user-controlled substitution. Their only output is a
# fixed success marker. If a command fails or times out, state is uncertain;
# no automatic retry is made.
INSTALL_COMMAND = r'''set -eu
umask 077
# Repeat the meaningful guards immediately before writing.
[ -f /etc/dropbear/dropbear_rsa_host_key ]
[ -s /etc/dropbear/dropbear_rsa_host_key ]
[ ! -L /etc/dropbear/dropbear_rsa_host_key ]
[ -f /etc/config/firewall ]
[ ! -L /etc/config/firewall ]
for x in uci cp cmp mkdir cat chmod sha256sum awk sh; do
  command -v "$x" >/dev/null 2>&1 || exit 21
done
[ ! -e /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ] || exit 22
if uci -q get firewall.be6500_ssh >/dev/null 2>&1; then exit 23; fi
pending=$(uci -q changes firewall 2>/dev/null) || exit 24
if [ -n "$pending" ]; then exit 24; fi
# A genuinely writable persistent volume is required, not an incidental /data dir.
mount_ok=$(LC_ALL=C awk '$2=="/data" {
 count++
 if (($1=="ubi1_1" || $1=="ubi1:cfg" || $1=="/dev/ubi1_1") &&
     $3=="ubifs" && $4 ~ /(^|,)rw(,|$)/) ok=1
 else ok=0
} END {if (count==1 && ok==1) print "yes"; else print "no"}' /proc/mounts)
[ "$mount_ok" = yes ] || exit 25
mkdir /data/be6500_ssh
chmod 700 /data/be6500_ssh
cp /etc/dropbear/dropbear_rsa_host_key /data/be6500_ssh/dropbear_rsa_host_key
chmod 600 /data/be6500_ssh/dropbear_rsa_host_key
cmp -s /etc/dropbear/dropbear_rsa_host_key /data/be6500_ssh/dropbear_rsa_host_key || exit 26
# Keep an original firewall config copy, not a rewrite of unrelated rules.
cp /etc/config/firewall /data/be6500_ssh/firewall.original
chmod 600 /data/be6500_ssh/firewall.original
cmp -s /etc/config/firewall /data/be6500_ssh/firewall.original || exit 27
cat > /data/be6500_ssh/start_ssh.sh <<'BE6500_BOOT_SCRIPT_END'
__BOOT_SCRIPT__BE6500_BOOT_SCRIPT_END
chmod 700 /data/be6500_ssh/start_ssh.sh
sh -n /data/be6500_ssh/start_ssh.sh >/dev/null 2>&1 || exit 28
sum=$(sha256sum /data/be6500_ssh/start_ssh.sh | awk '{print $1}')
[ "$sum" = '__SCRIPT_SHA__' ] || exit 29
# A dedicated new firewall section only; never edit existing UCI sections.
uci set firewall.be6500_ssh=include
uci set firewall.be6500_ssh.type=script
uci set firewall.be6500_ssh.path=/data/be6500_ssh/start_ssh.sh
uci set firewall.be6500_ssh.enabled=1
uci commit firewall
[ "$(uci -q get firewall.be6500_ssh)" = include ] || exit 30
[ "$(uci -q get firewall.be6500_ssh.path)" = /data/be6500_ssh/start_ssh.sh ] || exit 31
[ "$(uci -q get firewall.be6500_ssh.type)" = script ] || exit 32
[ "$(uci -q get firewall.be6500_ssh.enabled)" = 1 ] || exit 33
printf 'INSTALLED|1\n'
'''.replace('__BOOT_SCRIPT__', BOOT_SCRIPT).replace('__SCRIPT_SHA__', SCRIPT_SHA)

# Rollback can only remove our exact own section and own script. It never
# touches stock scripts, /etc/dropbear, NVRAM, bootloader or existing UCI peers.
UNINSTALL_COMMAND = r'''set -eu
umask 077
for x in uci sha256sum awk rm rmdir; do
  command -v "$x" >/dev/null 2>&1 || exit 41
done
[ -d /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ] || exit 42
[ -f /data/be6500_ssh/start_ssh.sh ] && [ ! -L /data/be6500_ssh/start_ssh.sh ] || exit 43
sum=$(sha256sum /data/be6500_ssh/start_ssh.sh | awk '{print $1}')
[ "$sum" = '__SCRIPT_SHA__' ] || exit 44
[ -f /data/be6500_ssh/dropbear_rsa_host_key ] &&
[ ! -L /data/be6500_ssh/dropbear_rsa_host_key ] || exit 45
[ -f /data/be6500_ssh/firewall.original ] &&
[ ! -L /data/be6500_ssh/firewall.original ] || exit 46
[ "$(uci -q get firewall.be6500_ssh)" = include ] || exit 47
[ "$(uci -q get firewall.be6500_ssh.type)" = script ] || exit 48
[ "$(uci -q get firewall.be6500_ssh.path)" = /data/be6500_ssh/start_ssh.sh ] || exit 49
[ "$(uci -q get firewall.be6500_ssh.enabled)" = 1 ] || exit 50
pending=$(uci -q changes firewall 2>/dev/null) || exit 51
if [ -n "$pending" ]; then exit 51; fi
uci -q delete firewall.be6500_ssh
uci commit firewall
if uci -q get firewall.be6500_ssh >/dev/null 2>&1; then exit 52; fi
# Remove only the three known private files. rmdir refuses unknown leftovers.
rm /data/be6500_ssh/start_ssh.sh
rm /data/be6500_ssh/dropbear_rsa_host_key
rm /data/be6500_ssh/firewall.original
rmdir /data/be6500_ssh
printf 'UNINSTALLED|1\n'
'''.replace('__SCRIPT_SHA__', SCRIPT_SHA)



# Independent readback, not a second write. A successful install means UCI is
# committed and the private boot script and key match the expected state.
VERIFY_COMMAND = r'''set -eu
[ -d /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ]
[ -f /data/be6500_ssh/start_ssh.sh ] && [ -x /data/be6500_ssh/start_ssh.sh ] &&
[ ! -L /data/be6500_ssh/start_ssh.sh ]
[ -f /data/be6500_ssh/dropbear_rsa_host_key ] &&
[ -s /data/be6500_ssh/dropbear_rsa_host_key ] &&
[ ! -L /data/be6500_ssh/dropbear_rsa_host_key ]
[ -f /data/be6500_ssh/firewall.original ] && [ ! -L /data/be6500_ssh/firewall.original ]
sum=$(sha256sum /data/be6500_ssh/start_ssh.sh | awk '{print $1}')
[ "$sum" = '__SCRIPT_SHA__' ]
[ "$(uci -q get firewall.be6500_ssh)" = include ]
[ "$(uci -q get firewall.be6500_ssh.type)" = script ]
[ "$(uci -q get firewall.be6500_ssh.path)" = /data/be6500_ssh/start_ssh.sh ]
[ "$(uci -q get firewall.be6500_ssh.enabled)" = 1 ]
printf 'VERIFIED|1\n'
'''.replace('__SCRIPT_SHA__', SCRIPT_SHA)

VERIFY_REMOVED_COMMAND = r'''set -eu
[ ! -e /data/be6500_ssh ] && [ ! -L /data/be6500_ssh ]
if uci -q get firewall.be6500_ssh >/dev/null 2>&1; then exit 1; fi
printf 'REMOVED|1\n'
'''

def _exec_fixed(session, command: str, marker: str, *, timeout=35, operation="") -> None:
    try:
        rc, out, err = session.run(command, timeout=timeout, limit=1024)
    except Exception:
        raise SafetyError('Состояние операции неизвестно (обрыв SSH или тайм-аут). '
                          'Не повторяйте автоматически; проверьте UCI и /data.') from None
    if rc != 0 or out.strip() != marker or err.strip():
        if operation == 'generated_key_install' and not out.strip() and not err.strip():
            early = {
                13: 'Необходимая системная команда, включая dropbearkey, не найдена.',
                20: 'Штатный RSA-ключ изменился с момента проверки.',
                21: 'Каталог постоянного SSH занят.',
                22: 'Обнаружен временный каталог незавершённой установки.',
                23: 'Секция постоянного SSH уже существует.',
                24: 'В firewall обнаружены несохранённые изменения.',
                25: 'Не подтверждено безопасное постоянное хранилище /data.',
                26: 'Недостаточно подтверждённого места в /data (минимум 128 КиБ).',
                28: 'Создание нового RSA-ключа через dropbearkey не удалось.',
                29: 'Новый RSA-ключ не прошёл проверку.',
            }
            if rc in early:
                raise SafetyError('Постоянный SSH: ' + early[rc] +
                                  ' После отказа проверьте состояние перед повторной попыткой.')
        raise SafetyError('Операция не подтверждена; состояние может быть частичным. '
                          'Не повторяйте автоматически; проверьте UCI и /data.')


def _root(session) -> None:
    rc, out, err = session.run('id -u', timeout=10, limit=64)
    if rc != 0 or out.strip() != '0' or err:
        raise SafetyError('Права root не подтверждены, операция запрещена.')


def install_persistent_ssh(session) -> str:
    """Install dedicated boot include; return 'generated' or 'copied'.

    Does not alter stock /etc key, NVRAM, root password or running Dropbear.
    Called only after explicit confirmation and web recheck in the GUI.
    """
    boot = inspect_ssh_boot(session)
    # Our dedicated firewall include starts Dropbear directly and does not use
    # the stock nvram ssh_en switch. Temporary activation legitimately leaves
    # ssh_en=0. Permit either *confirmed* 0 or 1, but not missing/unknown values.
    # All other exact platform/ownership guards still apply. Never write NVRAM.
    expected = {
        'init_script': 'executable',
        'rc_link': 'present',
        'channel': 'release',
        # Release and the observed six-X guard differ in meaning, but both
        # have a verified early-return branch when ssh_en != 1. Our separate
        # firewall include starts Dropbear without changing the stock script.
        'data_mount': 'ubi1_rw',
        'firewall_service': 'linked',
        'target_slot': 'free',
    }
    if boot.ssh_en not in ('enabled', 'disabled'):
        raise SafetyError('Постоянный SSH: состояние ssh_en не подтверждено '
                          '(ожидалось 0 или 1). Ничего не записано.')
    if boot.release_guard not in ('release_return', 'masked_return'):
        raise SafetyError('Постоянный SSH: проверка release_guard не пройдена '
                          '(получено ' + boot.release_guard + ', требуется подтверждённое '
                          'условие release или XXXXXX). Ничего не записано.')
    for field, required in expected.items():
        observed = getattr(boot, field)
        if observed != required:
            # All fields are validated fixed-category enums from the SSH probe,
            # not raw router file contents, passwords or key material.
            raise SafetyError('Постоянный SSH: проверка ' + field + ' не пройдена '
                              '(получено ' + observed + ', требуется ' + required + '). '
                              'Ничего не записано.')
    key_state = boot.current_host_key
    if key_state == 'regular':
        # Keep the original tested install path unchanged for a stock key.
        _exec_fixed(session, INSTALL_COMMAND, 'INSTALLED|1')
        outcome = 'copied'
    elif key_state in ('missing', 'empty'):
        # Source key state is checked again by the generated shell script.
        command = generated_install_command(key_state, BOOT_SCRIPT, SCRIPT_SHA)
        _exec_fixed(session, command, 'INSTALLED|1',
                    timeout=120, operation='generated_key_install')
        outcome = 'generated'
    else:
        raise SafetyError('Постоянный SSH: недопустимый тип штатного RSA-ключа: '
                          + key_state + '. Ничего не записано.')
    _exec_fixed(session, VERIFY_COMMAND, 'VERIFIED|1')
    return outcome


def uninstall_persistent_ssh(session) -> None:
    """Remove only our matching UCI section and files; no changes to running SSH."""
    _root(session)
    _exec_fixed(session, UNINSTALL_COMMAND, 'UNINSTALLED|1')
    _exec_fixed(session, VERIFY_REMOVED_COMMAND, 'REMOVED|1')


def inspect_persistent_ssh_state(session) -> str:
    """Read-only, fail-closed assessment of *our* persistent-SSH installation.

    'ours': exact script checksum, UCI configuration and private files match;
    'free': our slot is wholly unused, but other boot mechanisms may exist;
    'occupied': our name is occupied, incomplete, or differs from our script;
    'unknown': unable to verify. An open TCP port is never proof of persistence.
    """
    _root(session)
    try:
        rc, out, err = session.run(VERIFY_COMMAND, timeout=15, limit=256)
        if rc == 0 and out.strip() == 'VERIFIED|1' and not err.strip():
            return 'ours'
        # Explicitly fail closed on unexpectedly successful output.
        if rc == 0 or out.strip():
            return 'unknown'
        report = inspect_ssh_boot(session)
    except (SafetyError, OSError, ValueError):
        return 'unknown'
    if report.target_slot == 'occupied':
        return 'occupied'
    if report.target_slot == 'free':
        return 'free'
    return 'unknown'
