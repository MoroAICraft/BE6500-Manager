"""Safe stage-1 inventory of *old* XMiR RU/EN hooks on RN02 1.0.64.

Read-only by construction: no writes, config commits, service restarts, mounts,
file contents, file listings, router identity secrets, or automatic cleanup.
Only a fixed allowlist of paths/config keys can be queried. Remote answers are
strictly parsed into small enumerated values and cannot leak raw config values.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError, strict_identity

# Identifiers are stable report keys. Paths are fixed, never taken from user input.
PATHS = (
    ('lang_dir', '/etc/crontabs/patches'),
    ('lang_script', '/etc/crontabs/patches/lang_patch.sh'),
    ('stage_ru', '/etc/crontabs/patches/base.ru.lmo'),
    ('stage_en', '/etc/crontabs/patches/base.en.lmo'),
    ('backup_dir', '/etc/crontabs/patches/lang_backup'),
    ('backup_main_lang', '/etc/crontabs/patches/lang_backup/main_lang'),
    ('backup_sysinfo', '/etc/crontabs/patches/lang_backup/sysinfo.htm'),
    ('backup_fw_stable', '/etc/crontabs/patches/lang_backup/fw_stable'),
    ('backup_base_ru', '/etc/crontabs/patches/lang_backup/base.ru.lmo'),
    ('backup_base_en', '/etc/crontabs/patches/lang_backup/base.en.lmo'),
    ('installed_ru', '/usr/lib/lua/luci/i18n/base.ru.lmo'),
    ('installed_en', '/usr/lib/lua/luci/i18n/base.en.lmo'),
    ('sysinfo', '/usr/lib/lua/luci/view/web/inc/sysinfo.htm'),
    ('mirror_luci', '/tmp/_usr_lib_lua_luci'),
    ('mirror_xq', '/tmp/_usr_share_xiaoqiang'),
    ('ssh_dir', '/data/be6500_ssh'),
)
FLAGS = (
    'luci_ru', 'luci_en', 'firewall_lang',
    'firewall_ssh_old', 'firewall_ssh_ours', 'luci_lang',
    'firewall_lang_path', 'firewall_lang_enabled',
    'cron_lang', 'boot_lang', 'mount_luci', 'mount_xq',
)
STATES = frozenset({'file', 'dir', 'link', 'other', 'absent'})
FLAG_STATES = {
    'luci_ru': frozenset({'yes', 'no'}),
    'luci_en': frozenset({'yes', 'no'}),
    'luci_lang': frozenset({'ru','en','zh-cn','zh_hk','zh_tw','zh-hk','zh-tw','other','absent'}),
    'firewall_lang': frozenset({'yes', 'no'}),
    'firewall_lang_path': frozenset({'expected', 'other', 'absent'}),
    'firewall_lang_enabled': frozenset({'yes', 'no', 'other', 'absent'}),
    'firewall_ssh_old': frozenset({'yes', 'no'}),
    'firewall_ssh_ours': frozenset({'yes', 'no'}),
    'cron_lang': frozenset({'yes', 'no'}),
    'boot_lang': frozenset({'yes', 'no'}),
    'mount_luci': frozenset({'yes', 'no'}),
    'mount_xq': frozenset({'yes', 'no'}),
}


def _q(path: str) -> str:
    # Internal literal paths only. Defense in depth against future refactoring.
    if not path.startswith('/') or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-' for c in path):
        raise RuntimeError('Nonliteral diagnostic path')
    return "'" + path + "'"


def build_command() -> str:
    """Construct finite POSIX sh probes, emitting only keys and enumerated states."""
    lines = [
        'command -v uci >/dev/null 2>&1 || exit 11',
        'command -v grep >/dev/null 2>&1 || exit 13',
        '[ -r /proc/mounts ] || exit 12',
        "printf 'BEGIN|LANG_INV_1\\n'",
    ]
    for key, path in PATHS:
        q = _q(path)
        lines.append(
            f'if [ -L {q} ]; then s=link; elif [ -f {q} ]; then s=file; '
            f'elif [ -d {q} ]; then s=dir; elif [ -e {q} ]; then s=other; '
            f'else s=absent; fi; printf \'PATH|{key}|%s\\n\' "$s"'
        )
    for key, config in (
        ('luci_ru','luci.languages.ru'), ('luci_en','luci.languages.en'),
        ('firewall_lang','firewall.auto_lang_patch'),
        ('firewall_ssh_old','firewall.auto_ssh_patch'),
        ('firewall_ssh_ours','firewall.be6500_ssh'),
    ):
        lines.append(f'if uci -q get {config} >/dev/null 2>&1; then s=yes; else s=no; fi; '
                     f'printf \'FLAG|{key}|%s\\n\' "$s"')
    lines.extend([
        'v=$(uci -q get luci.main.lang 2>/dev/null); r=$?; '
        'if [ "$r" -ne 0 ]; then s=absent; else '
        'case "$v" in ru|en|zh-cn|zh_hk|zh_tw|zh-hk|zh-tw) s=$v;; *) s=other;; esac; fi; '
        'printf \'FLAG|luci_lang|%s\\n\' "$s"',
        'v=$(uci -q get firewall.auto_lang_patch.path 2>/dev/null); r=$?; '
        'if [ "$r" -ne 0 ]; then s=absent; '
        'elif [ "$v" = \'/etc/crontabs/patches/lang_patch.sh\' ]; then s=expected; '
        'else s=other; fi; printf \'FLAG|firewall_lang_path|%s\\n\' "$s"',
        'v=$(uci -q get firewall.auto_lang_patch.enabled 2>/dev/null); r=$?; '
        'if [ "$r" -ne 0 ]; then s=absent; else '
        'case "$v" in 1) s=yes;; 0) s=no;; *) s=other;; esac; fi; '
        'printf \'FLAG|firewall_lang_enabled|%s\\n\' "$s"',
        'if [ -f /etc/crontabs/root ] && grep -Fq \'/lang_patch.sh\' /etc/crontabs/root 2>/dev/null; '
        'then s=yes; else s=no; fi; printf \'FLAG|cron_lang|%s\\n\' "$s"',
        'if [ -f /etc/init.d/boot ] && grep -Fq \'/lang_patch.sh\' /etc/init.d/boot 2>/dev/null; '
        'then s=yes; else s=no; fi; printf \'FLAG|boot_lang|%s\\n\' "$s"',
        'if [ -r /proc/mounts ] && grep -Fq \' /usr/lib/lua/luci \' /proc/mounts; '
        'then s=yes; else s=no; fi; printf \'FLAG|mount_luci|%s\\n\' "$s"',
        'if [ -r /proc/mounts ] && grep -Fq \' /usr/share/xiaoqiang \' /proc/mounts; '
        'then s=yes; else s=no; fi; printf \'FLAG|mount_xq|%s\\n\' "$s"',
        "printf 'END|LANG_INV_1\\n'",
    ])
    return '\n'.join(lines)


@dataclass(frozen=True)
class LanguageInventory:
    paths: tuple[tuple[str, str], ...]
    flags: tuple[tuple[str, str], ...]

    def text(self, lang: str = 'ru') -> str:
        ru = lang != 'en'
        hdr = ('BE6500 RN02 / MiWiFi 1.0.64 — инвентаризация локализации (ТОЛЬКО ЧТЕНИЕ)' if ru else
               'BE6500 RN02 / MiWiFi 1.0.64 — language inventory (READ-ONLY)')
        lines = [hdr, 'protocol=LANG_INV_1', 'router_write=NONE', 'root_ssh=REQUIRED',
                 'SECRET_VALUES=NOT_COLLECTED', '',
                 'FILES / PATHS:']
        known = dict(PATHS)
        for key, state in self.paths:
            lines.append(f'  {key} ({known[key]}) = {state}')
        lines += ['', 'CONFIGURATION / HOOKS:']
        for key, value in self.flags:
            lines.append(f'  {key} = {value}')
        lines += ['', ('Вывод: это только наличие известных следов. Он НЕ доказывает, что файлы принадлежат патчеру, '
                       'и НЕ разрешает их удаление.' if ru else
                       'Note: this detects known traces only. It does NOT prove provenance or authorize deletion.'),
                  ('Китайские языки, SSH/root, настройки сети и прошивка не изменялись.' if ru else
                   'Chinese languages, SSH/root, network configuration and firmware were not changed.'),
                  ('Translate Mi при визуальной проверке выключить.' if ru else
                   'Disable Translate Mi for visual comparison.')]
        return '\n'.join(lines) + '\n'


def parse_inventory(output: str) -> LanguageInventory:
    if not isinstance(output, str) or len(output) > 8192 or '\x00' in output:
        raise SafetyError('Диагностика локализации: неверный размер ответа.')
    lines = output.splitlines()
    want = 2 + len(PATHS) + len(FLAGS)
    if len(lines) != want or lines[0] != 'BEGIN|LANG_INV_1' or lines[-1] != 'END|LANG_INV_1':
        raise SafetyError('Диагностика локализации: неполный или неизвестный ответ.')
    paths, flags = [], []
    middle = lines[1:-1]
    for (key, path), line in zip(PATHS, middle[:len(PATHS)]):
        if line not in [f'PATH|{key}|{state}' for state in STATES]:
            raise SafetyError('Диагностика локализации: некорректные метаданные файлов.')
        paths.append((key, line.rsplit('|',1)[1]))
    for key, line in zip(FLAGS, middle[len(PATHS):]):
        if line not in [f'FLAG|{key}|{state}' for state in FLAG_STATES[key]]:
            raise SafetyError('Диагностика локализации: некорректные метаданные конфигурации.')
        flags.append((key, line.rsplit('|',1)[1]))
    return LanguageInventory(tuple(paths), tuple(flags))


def web_identity_fallback_possible(session, web) -> bool:
    """Permit a separate read-only inventory when SSH version metadata is missing.

    The normal SSH verification has already checked uid=0 and rejected any
    *conflicting* model/version strings. This fallback never sets session.verified:
    all other operations retain their original safety requirements.
    """
    if session is None or web is None:
        return False
    if not getattr(session, 'ip', None) or session.ip != getattr(web, 'ip', None):
        return False
    if not callable(getattr(web, 'recheck', None)):
        return False
    identity = getattr(web, 'identity', None)
    if identity is None:
        return False
    try:
        strict_identity(identity)
    except (SafetyError, AttributeError, TypeError):
        return False
    return True


def inspect_language_inventory(session, verified_web=None) -> LanguageInventory:
    """Inspect via verified SSH identity or independently rechecked WEB identity.

    WEB fallback applies to this metadata-only operation and nowhere else.
    It first reconfirms the web hardware/firmware (and device ID when known),
    and separately rechecks uid=0 over the same SSH connection.
    """
    if not getattr(session, 'verified', False):
        if not web_identity_fallback_possible(session, verified_web):
            raise SafetyError('Диагностика языков: нет подтверждённой модели RN02 / 1.0.64 для SSH-соединения.')
        verified_web.recheck()  # GET only; no web login or router writes.
        rc, uid, err = session.run('id -u', timeout=10, limit=32)
        if rc != 0 or uid.strip() != '0' or err.strip():
            raise SafetyError('Диагностика языков: повторная проверка uid=0 не пройдена.')
    rc, out, err = session.run(build_command(), timeout=30, limit=8192)
    if rc != 0 or err.strip():
        raise SafetyError('Диагностика локализации не завершена; результаты не используются.')
    return parse_inventory(out)
