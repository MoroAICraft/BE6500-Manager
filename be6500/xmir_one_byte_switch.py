"""Narrow owner-approved switch of the OLD XMiR firewall include: 1 byte only.

Requires the exact private Stage 9L ZIP stored on the owner's PC. In particular,
this does not remove XMiR, restore files, change LuCI, restart firewall or reboot.
Neither the ZIP contents nor user secrets are serialized into SSH commands.

There is NO claim of independent recovery if both SSH and web access are lost.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import zipfile

from .core import SafetyError
from .router_xmir_live_reference import inspect_live_reference, load_9l

PROTOCOL = 'BE6500_XMIR_ONE_BYTE_9Y'
FIREWALL = '/etc/config/firewall'
LUCI = '/etc/config/luci'
OLD_SCRIPT = '/etc/crontabs/patches/lang_patch.sh'


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Plan:
    luci_sha: str
    source_sha: str
    disabled_sha: str
    offset: int
    size: int
    mode: str
    uid: int
    gid: int


def create_plan(archive: str | Path) -> Plan:
    """Local only. Source is *exact*, SHA-pinned private backup from Stage 9L."""
    refs = load_9l(archive)  # strict 9L zip SHA, file SHA, size and metadata gates
    if tuple(k for k, _, _ in refs) != ('luci', 'firewall'):
        raise SafetyError('9Y: в ZIP 9L отсутствуют две ожидаемые конфигурации.')
    try:
        with zipfile.ZipFile(archive, 'r') as z:
            raw = z.read('configs/firewall.bin')
    except Exception:
        raise SafetyError('9Y: частная копия firewall из 9L недоступна.') from None
    if digest(raw) != refs[1][1] or not 0 < len(raw) <= 262144:
        raise SafetyError('9Y: исходный firewall не совпадает с проверенной копией.')
    meta = refs[1][2].split(':')
    if len(meta) != 4 or int(meta[3]) != len(raw):
        raise SafetyError('9Y: некорректные атрибуты исходного firewall.')

    # Restrict editing to a SINGLE, uniquely named UCI include section. No
    # transformations of encoding, newlines, formatting or other options.
    sections = list(re.finditer(rb'(?m)^[ \t]*config[ \t]+\S+[^\r\n]*(?:\r?\n|\Z)', raw))
    targets = []
    for i, m in enumerate(sections):
        first = m.group().rstrip(b'\r\n').strip()
        if re.fullmatch(rb'config[ \t]+include[ \t]+(?:\x27auto_lang_patch\x27|"auto_lang_patch"|auto_lang_patch)', first):
            targets.append((m.end(), sections[i+1].start() if i + 1 < len(sections) else len(raw)))
    if len(targets) != 1:
        raise SafetyError('9Y: единственный раздел auto_lang_patch не найден; отказ без записи.')
    lo, hi = targets[0]
    body = raw[lo:hi]
    lines = body.splitlines(keepends=True)
    options = {}
    cur = lo
    digit_offset = None
    for line in lines:
        stripped = line.rstrip(b'\r\n').strip()
        if not stripped or stripped.startswith(b'#'):
            cur += len(line)
            continue
        m = re.fullmatch(rb'option[ \t]+([a-z_]+)[ \t]+(?:\x27([^\x27]*)\x27|"([^\"]*)"|([^ \t\r\n]+))', stripped)
        if m is None:
            raise SafetyError('9Y: неизвестный формат параметров XMiR; отказ.')
        key = m.group(1)
        if key in options:
            raise SafetyError('9Y: дублированный параметр XMiR; отказ.')
        value = next((v for v in m.groups()[1:] if v is not None), None)
        options[key] = value
        if key == b'enabled':
            if value != b'1':
                raise SafetyError('9Y: исходный XMiR уже отключён или отличается от 9L.')
            token = re.search(rb'(?:\x271\x27|"1"|(?<!\w)1(?!\w))', line)
            if token is None:
                raise SafetyError('9Y: не удалось определить единственный байт enabled.')
            at = token.start() + (1 if line[token.start():token.start()+1] in (b"'", b'"') else 0)
            digit_offset = cur + at
        cur += len(line)
    if options != {b'path': OLD_SCRIPT.encode(), b'enabled': b'1', b'type': b'script'}:
        raise SafetyError('9Y: опции XMiR отличаются от утверждённых; отказ.')
    if digit_offset is None or raw[digit_offset:digit_offset+1] != b'1':
        raise SafetyError('9Y: точная позиция байта не подтверждена.')
    candidate = raw[:digit_offset] + b'0' + raw[digit_offset+1:]
    if sum(a != b for a,b in zip(raw,candidate)) != 1:
        raise AssertionError('unexpected candidate')
    return Plan(refs[0][1], refs[1][1], digest(candidate), digit_offset, len(raw),
                meta[0], int(meta[1]), int(meta[2]))


def build_command(plan: Plan, *, enable: bool = False) -> str:
    """Fixed remote values; only a byte is changed in-place by BusyBox dd.

    A failed, interrupted or concurrent operation yields NO success claim. The
    user must inspect the router rather than retry blindly.
    """
    if not isinstance(plan, Plan) or not (0 <= plan.offset < plan.size <= 262144):
        raise SafetyError('9Y: недопустимый план.')
    for s in (plan.luci_sha, plan.source_sha, plan.disabled_sha):
        if re.fullmatch(r'[0-9a-f]{64}', s) is None:
            raise SafetyError('9Y: недопустимый SHA.')
    if not re.fullmatch(r'[0-7]{3,4}', plan.mode) or plan.uid < 0 or plan.gid < 0 or plan.uid > 65535 or plan.gid > 65535:
        raise SafetyError('9Y: недопустимые атрибуты.')
    if enable:
        old, new, oldval, newval = plan.disabled_sha, plan.source_sha, '0', '1'
        action = 'RESTORED'
    else:
        old, new, oldval, newval = plan.source_sha, plan.disabled_sha, '1', '0'
        action = 'DISABLED'
    # No UCI commit: the old independent SSH hook remains byte-for-byte intact.
    # No firewall reload: the user controls when to reboot after receiving a receipt.
    lines = [
        '[ "$(id -u)" = 0 ] || exit 11',
        'for t in sha256sum stat dd uci sync; do command -v "$t" >/dev/null 2>&1 || exit 12; done',
        '[ -d /etc ] && [ ! -L /etc ] && [ -d /etc/config ] && [ ! -L /etc/config ] || exit 13',
        f'[ -f {FIREWALL} ] && [ ! -L {FIREWALL} ] || exit 14',
        f'[ -f {LUCI} ] && [ ! -L {LUCI} ] || exit 14',
        'clean() {',
        '  for pkg in luci firewall; do x=$(uci -q changes "$pkg" 2>/dev/null) || exit 15; [ -z "$x" ] || exit 16; done',
        '}',
        'hash() { x=$(sha256sum "$1" 2>/dev/null) || exit 17; printf "%s" "${x%% *}"; }',
        'clean',
        f'[ "$(hash {LUCI})" = "{plan.luci_sha}" ] || exit 18',
        f'[ "$(hash {FIREWALL})" = "{old}" ] || exit 19',
        f'[ "$(stat -c %a:%u:%g:%s:%h {FIREWALL} 2>/dev/null)" = "{plan.mode}:{plan.uid}:{plan.gid}:{plan.size}:1" ] || exit 20',
        "[ \"$(uci -q get firewall.auto_lang_patch 2>/dev/null)\" = include ] || exit 21",
        f'[ "$(uci -q get firewall.auto_lang_patch.enabled 2>/dev/null)" = "{oldval}" ] || exit 22',
        f'[ "$(uci -q get firewall.auto_lang_patch.path 2>/dev/null)" = "{OLD_SCRIPT}" ] || exit 23',
        '[ "$(uci -q get firewall.auto_lang_patch.type 2>/dev/null)" = script ] || exit 24',
        'if uci -q get firewall.auto_lang_patch.reload >/dev/null 2>&1; then exit 25; fi',
        '[ "$(uci -q get firewall.be6500_ssh 2>/dev/null)" = include ] || exit 26',
        'clean',
        f'[ "$(hash {FIREWALL})" = "{old}" ] || exit 27',
        # Safe during normal operation: old hook will no longer be configured
        # for the next boot, but existing tmpfs binds stay in place until then.
        f"printf '{newval}' | dd of={FIREWALL} bs=1 seek={plan.offset} count=1 conv=notrunc 2>/dev/null || exit 28",
        'sync || exit 29',
        f'[ "$(hash {FIREWALL})" = "{new}" ] || exit 30',
        f'[ "$(hash {LUCI})" = "{plan.luci_sha}" ] || exit 31',
        f'[ "$(stat -c %a:%u:%g:%s:%h {FIREWALL} 2>/dev/null)" = "{plan.mode}:{plan.uid}:{plan.gid}:{plan.size}:1" ] || exit 32',
        f'[ "$(uci -q get firewall.auto_lang_patch.enabled 2>/dev/null)" = "{newval}" ] || exit 33',
        '[ "$(uci -q get firewall.be6500_ssh 2>/dev/null)" = include ] || exit 34',
        'clean',
        f"printf 'BEGIN|{PROTOCOL}\\nSTATE|{action}\\nEND|{PROTOCOL}\\n'",
    ]
    cmd = '\n'.join(lines)
    if len(cmd.encode('ascii')) > 3500:
        raise SafetyError('9Y: слишком длинная команда SSH.')
    return cmd


@dataclass(frozen=True)
class Receipt:
    state: str
    def text(self, lang: str = 'ru') -> str:
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — XMiR one-byte control',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'changed_bytes=1',
            'xmir_files_deleted=NO',
            'firewall_reload=NO',
            'router_reboot=NO',
            'ssh_hook_modified=NO',
            'luci_config_modified=NO',
            'ru_en_installed=NO',
            'reboot_required_for_runtime_test=' + ('YES' if self.state == 'DISABLED' else 'NO'),
            'automatic_rollback=NOT_AVAILABLE_IF_SSH_LOST',
            ''))


def execute_switch(session, archive, *, enable: bool = False, verified_web=None) -> Receipt:
    plan = create_plan(archive)
    if enable:
        from .router_language_diagnostics import inspect_language_inventory
        snap = inspect_language_inventory(session, verified_web=verified_web)
        files = dict(snap.paths)
        if any(files.get(k) != 'file' for k in ('lang_script','stage_ru','stage_en')):
            raise SafetyError('9Y: файлы XMiR перенесены или отсутствуют. Сначала верните 3 файла из карантина 9Z.')
    if not enable:
        report = inspect_live_reference(session, archive, verified_web=verified_web)
        if not all(v == 'match' for _, v in report.states):
            raise SafetyError('9Y: заводские ссылки или приватная копия 9L больше не совпадают.')
    cmd = build_command(plan, enable=enable)
    try:
        rc, out, err = session.run(cmd, timeout=45, limit=256)
    except Exception:
        raise SafetyError('9Y: состояние ПОСЛЕ команды неизвестно. Ничего не повторяйте вслепую.') from None
    expected = '\n'.join((f'BEGIN|{PROTOCOL}', 'STATE|'+('RESTORED' if enable else 'DISABLED'), f'END|{PROTOCOL}', ''))
    if rc != 0 or err.strip() or out != expected:
        raise SafetyError('9Y: команда не подтвердилась. Проверьте состояние отдельно; не повторяйте вслепую.')
    return Receipt('RESTORED' if enable else 'DISABLED')
