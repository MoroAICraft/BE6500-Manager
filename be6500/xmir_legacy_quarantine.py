"""First reversible physical cleanup of three *inactive*, hash-pinned XMiR staging files.

Post-9Y / post-reboot ONLY. Old script and two staged LMO files are MOVED
inside the same directory to fixed quarantine names, not executed/deleted.
Both owner's private backups 9L and 9E are required and verified locally.
Live firewall and LuCI exact hashes, both mount points, cron and independent
SSH hook must pass again. NO UCI writes, mounts, deletion or service reload.

This does NOT claim complete XMiR cleanup. Legacy backups and UCI keys stay
until a separate, reversible replacement-localization transition.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import zipfile

from .core import SafetyError
from .router_language_diagnostics import inspect_language_inventory
from .router_xmir_backup import PINNED as FILE_PINS, AUDIT_MAP
from .xmir_one_byte_switch import create_plan

PROTOCOL = 'BE6500_XMIR_LEGACY_HOLD_9Z'
FILES = tuple((key, AUDIT_MAP[key], n, digest) for key, n, digest in FILE_PINS
              if key in ('old_script', 'stage_ru', 'stage_en'))
HOLD_SUFFIX = '.be6500-xmir9z-hold'
INV_KEY = {'old_script':'lang_script', 'stage_ru':'stage_ru', 'stage_en':'stage_en'}
assert len(FILES) == 3 and all(p.startswith('/etc/crontabs/patches/') for _, p, _, _ in FILES)


def verify_private_9e(path):
    """Verify 9E archive entirely on PC. No bytes sent to router or reports."""
    try:
        zp = Path(path)
        if not zp.is_file() or zp.stat().st_size > 1_048_576:
            raise ValueError('size')
        with zipfile.ZipFile(zp, 'r') as z:
            want = {'manifest.json'} | {f'files/{k}.bin' for k, _, _ in FILE_PINS}
            if len(z.infolist()) != len(want) or set(z.namelist()) != want or z.testzip() is not None:
                raise ValueError('members')
            m = json.loads(z.read('manifest.json'))
            if (m.get('protocol') != 'XMIR_BACKUP_9E' or
                    m.get('device') != 'Xiaomi BE6500 RN02' or
                    m.get('firmware') != 'MiWiFi 1.0.64' or
                    set(m.get('files', {})) != {k for k, _, _ in FILE_PINS}):
                raise ValueError('manifest')
            for key, n, expected in FILE_PINS:
                r = m['files'][key]
                expected_name = f'files/{key}.bin'
                raw = z.read(expected_name)
                if (r.get('archive_name') != expected_name or
                        r.get('source_path') != AUDIT_MAP[key] or
                        r.get('size') != n or r.get('sha256') != expected or
                        len(raw) != n or hashlib.sha256(raw).hexdigest() != expected or
                        not re.fullmatch(r'[0-7]{3,4}', str(r.get('mode', ''))) or
                        any(type(r.get(k)) is not int or not (0 <= r[k] < 2**32) for k in ('uid', 'gid'))):
                    raise ValueError('entry')
    except Exception:
        raise SafetyError('Очистка 9Z: ZIP 9E не прошёл проверку; на роутере ничего не изменено.') from None


def _gate_inventory(report, *, restore):
    flags = dict(report.flags)
    paths = dict(report.paths)
    required = {'firewall_lang':'yes', 'firewall_lang_path':'expected',
                'firewall_lang_enabled':'no', 'firewall_ssh_ours':'yes',
                'mount_luci':'no', 'mount_xq':'no', 'cron_lang':'no', 'boot_lang':'no'}
    if any(flags.get(k) != v for k, v in required.items()):
        raise SafetyError('Очистка 9Z: старый XMiR не выключен или SSH/монтирования отличаются; отказ.')
    if not restore and any(paths.get(INV_KEY[k]) != 'file' for k, _, _, _ in FILES):
        raise SafetyError('Очистка 9Z: исходные три файла изменены/отсутствуют; отказ.')
    if restore and any(paths.get(INV_KEY[k]) not in ('file','absent') for k, _, _, _ in FILES):
        raise SafetyError('9Z: неожиданные исходные файлы; восстановление заблокировано.')


def _checked_hash(hexstr):
    if not isinstance(hexstr,str) or not re.fullmatch('[0-9a-f]{64}', hexstr):
        raise SafetyError('9Z: неверный SHA256.')
    return hexstr


def build_command(plan, *, restore=False):
    """Small fixed POSIX sh command. No dynamic remote paths or secret bytes."""
    fhash = _checked_hash(plan.disabled_sha)
    lhash = _checked_hash(plan.luci_sha)
    lines = [
        '[ "$(id -u)" = 0 ] || exit 10',
        'for t in stat sha256sum uci mv grep; do command -v "$t" >/dev/null 2>&1 || exit 11; done',
        'for p in /etc /etc/config /etc/crontabs /etc/crontabs/patches /data/be6500_ssh; do [ -d "$p" ] && [ ! -L "$p" ] || exit 12; done',
        'for p in /etc/config/firewall /etc/config/luci /data/be6500_ssh/start_ssh.sh; do [ -f "$p" ] && [ ! -L "$p" ] || exit 12; done',
        '[ -f /proc/mounts ] || exit 13',
        'if grep -Fq " /usr/lib/lua/luci " /proc/mounts || grep -Fq " /usr/share/xiaoqiang " /proc/mounts; then exit 14; fi',
        'if [ -f /etc/crontabs/root ] && grep -Fq /lang_patch.sh /etc/crontabs/root; then exit 15; fi',
        'if [ -f /etc/init.d/boot ] && grep -Fq /lang_patch.sh /etc/init.d/boot; then exit 16; fi',
        '[ "$(uci -q get firewall.auto_lang_patch.enabled 2>/dev/null)" = 0 ] || exit 17',
        '[ "$(uci -q get firewall.auto_lang_patch.path 2>/dev/null)" = /etc/crontabs/patches/lang_patch.sh ] || exit 18',
        '[ "$(uci -q get firewall.be6500_ssh 2>/dev/null)" = include ] || exit 19',
        '[ "$(uci -q get firewall.be6500_ssh.path 2>/dev/null)" = /data/be6500_ssh/start_ssh.sh ] || exit 20',
        '[ "$(uci -q get firewall.be6500_ssh.enabled 2>/dev/null)" = 1 ] || exit 21',
        'clean() { for pkg in luci firewall; do x=$(uci -q changes "$pkg" 2>/dev/null) || exit 22; [ -z "$x" ] || exit 23; done; }',
        'hash() { h=$(sha256sum "$1" 2>/dev/null) || exit 24; printf "%s" "${h%% *}"; }',
        'clean',
        f'[ "$(hash /etc/config/firewall)" = {fhash} ] || exit 25',
        f'[ "$(hash /etc/config/luci)" = {lhash} ] || exit 26',
        '[ "$(uci -q get luci.main.lang 2>/dev/null)" = zh_cn ] || exit 27',
        'valid() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %s "$1" 2>/dev/null)" = "$2" ] && [ "$(hash "$1")" = "$3" ]; }',
    ]
    # Preflight must examine every involved path before the first rename.
    for key, src, n, h in FILES:
        dst = src + HOLD_SUFFIX
        if restore:
            lines.extend([
                f'if [ -e {src} ] || [ -L {src} ]; then valid {src} {n} {h} || exit 30; [ ! -e {dst} ] && [ ! -L {dst} ] || exit 31;',
                f'else valid {dst} {n} {h} || exit 32; fi',
            ])
        else:
            lines.extend([f'valid {src} {n} {h} || exit 30',f'[ ! -e {dst} ] && [ ! -L {dst} ] || exit 31'])
    lines += ['clean',f'[ "$(hash /etc/config/firewall)" = {fhash} ] || exit 33']
    for key,src,n,h in FILES:
        dst=src+HOLD_SUFFIX
        if restore:
            lines.append(f'if [ -e {dst} ]; then mv {dst} {src} || exit 41; fi')
            lines.append(f'valid {src} {n} {h} || exit 42')
        else:
            lines.append(f'mv {src} {dst} || exit 43')
            lines.append(f'valid {dst} {n} {h} && [ ! -e {src} ] || exit 44')
    lines += [
        f'[ "$(hash /etc/config/firewall)" = {fhash} ] || exit 45',
        f'[ "$(hash /etc/config/luci)" = {lhash} ] || exit 46',
        '[ "$(uci -q get firewall.be6500_ssh.enabled 2>/dev/null)" = 1 ] || exit 47',
        'clean',
        f"printf 'BEGIN|{PROTOCOL}\\nSTATE|{'RESTORED' if restore else 'QUARANTINED'}\\nEND|{PROTOCOL}\\n'",
    ]
    out = '\n'.join(lines)
    if len(out.encode('ascii')) > 5200:
        raise SafetyError('9Z: команда превышает безопасный бюджет SSH.')
    return out


@dataclass(frozen=True)
class Receipt:
    state: str
    def text(self, lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — XMiR legacy staging quarantine',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'old_autostart=DISABLED',
            'known_staging_files_moved=' + ('3' if self.state=='QUARANTINED' else '0'),
            'known_staging_files_restored=' + ('3' if self.state=='RESTORED' else '0'),
            'full_xmir_cleanup=NO',
            'legacy_UCI_options_modified=NO',
            'backup_files_deleted=NO',
            'our_RU_EN_installed=NO',
            'ssh_hook_modified=NO',
            'router_reboot=NO',
            'files_permanently_deleted=NO',
            'private_backup_contents_exported=NO',
            ''))


def run_quarantine(session, archive_9l, archive_9e, *, restore=False, verified_web=None):
    plan = create_plan(archive_9l)
    verify_private_9e(archive_9e)
    before = inspect_language_inventory(session, verified_web=verified_web)
    _gate_inventory(before, restore=restore)
    script = build_command(plan, restore=restore)
    try:
        rc, out, err = session.run(script, timeout=55, limit=350)
    except Exception:
        raise SafetyError('9Z: соединение прервано, состояние трёх файлов неизвестно. Не повторяйте перемещение; используйте проверку/возврат.') from None
    expected = f'BEGIN|{PROTOCOL}\nSTATE|{"RESTORED" if restore else "QUARANTINED"}\nEND|{PROTOCOL}\n'
    if rc != 0 or err.strip() or out != expected:
        raise SafetyError('9Z: перемещение не подтверждено; состояние проверьте перед дальнейшими действиями.')
    after = inspect_language_inventory(session, verified_web=verified_web)
    _gate_inventory(after, restore=True)
    after_paths = dict(after.paths)
    if any(after_paths.get(INV_KEY[k]) != ('file' if restore else 'absent') for k, *_ in FILES):
        raise SafetyError('9Z: после действия три пути не в ожидаемом состоянии.')
    if before.flags != after.flags:
        raise SafetyError('9Z: неожиданное изменение параметров UCI/SSH после перемещения.')
    return Receipt('RESTORED' if restore else 'QUARANTINED')
