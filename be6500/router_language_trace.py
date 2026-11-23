"""Second-stage, read-only XMiR RU/EN trace inspection for RN02 / MiWiFi 1.0.64.

Only bounded, enumerated answers and file-size metadata are exported. Nothing
from scripts, firmware configuration, or private files is copied to a report.
The tool never executes the discovered shell script or changes the router.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

from .core import SafetyError
from .router_language_diagnostics import inspect_language_inventory, LanguageInventory

PROTOCOL = 'LANG_TRACE_2'
SCRIPT = '/etc/crontabs/patches/lang_patch.sh'

# Presence of *fixed literal markers* is not a proof that a script performs a
# corresponding action. We intentionally report merely presence/absence.
MARKERS = (
    ('script_bind_mount', 'mount --bind'),
    ('script_language_glob', 'base.*.lmo'),
    ('script_channel_release', "CHANNEL 'release'"),
    ('script_sysinfo_edit', 'sysinfo.htm'),
    ('script_register_ru', 'luci.languages.ru'),
    ('script_register_en', 'luci.languages.en'),
    ('script_luci_reload', 'luci-reload'),
    ('script_ref_ssh', 'ssh_patch.sh'),
    ('script_full_web_patch', 'lang_patch_www.sh'),
)
LANG_FILES = (
    ('stage_ru', '/etc/crontabs/patches/base.ru.lmo'),
    ('active_ru', '/usr/lib/lua/luci/i18n/base.ru.lmo'),
    ('stage_en', '/etc/crontabs/patches/base.en.lmo'),
    ('active_en', '/usr/lib/lua/luci/i18n/base.en.lmo'),
)
COMPARISONS = (
    ('ru_stage_active', LANG_FILES[0][1], LANG_FILES[1][1]),
    ('en_stage_active', LANG_FILES[2][1], LANG_FILES[3][1]),
)
MIRRORS = (
    ('luci_mirror_identity', '/tmp/_usr_lib_lua_luci', '/usr/lib/lua/luci'),
    ('xiaoqiang_mirror_identity', '/tmp/_usr_share_xiaoqiang', '/usr/share/xiaoqiang'),
)
# Order is part of the wire protocol; never accept fields in another order.
KEYS = tuple(x[0] for x in MARKERS + LANG_FILES + COMPARISONS + MIRRORS)
SIMPLE = frozenset(('yes', 'no', 'missing', 'unknown'))
COMPARE = frozenset(('same', 'different', 'missing', 'unknown'))
SIZE = re.compile(r'(?:0|[1-9][0-9]{0,7})\Z')


def _q(path: str) -> str:
    if not path.startswith('/') or any(c not in
        'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-' for c in path):
        raise RuntimeError('Unexpected diagnostic path')
    return "'" + path + "'"


def build_command() -> str:
    """Fixed POSIX shell: no recursive walks, shell evaluation or mutations."""
    lines = [
        'command -v grep >/dev/null 2>&1 || exit 11',
        "printf 'BEGIN|LANG_TRACE_2\\n'",
    ]
    scr = _q(SCRIPT)
    for key, needle in MARKERS:
        # Shell quotes are for *compile-time* literal needles, not user input.
        if "'" in needle:
            sqneedle = "'" + needle.replace("'", "'\\''") + "'"
        else:
            sqneedle = "'" + needle + "'"
        lines.append(
            f'if [ -L {scr} ] || [ ! -f {scr} ]; then s=missing; '
            f'elif [ ! -r {scr} ]; then s=unknown; '
            f'else grep -Fq {sqneedle} {scr} 2>/dev/null; r=$?; '
            'case "$r" in 0) s=yes;; 1) s=no;; *) s=unknown;; esac; fi; '
            f"printf 'ITEM|{key}|%s\\n' \"$s\""
        )
    for key, path in LANG_FILES:
        qp = _q(path)
        # stat is optional: never use wc/cat to stream even an unexpected file.
        lines.append(
            f'if [ -L {qp} ]; then s=unknown; '
            f'elif [ ! -f {qp} ]; then s=missing; '
            'elif ! command -v stat >/dev/null 2>&1; then s=unknown; '
            f'else n=$(stat -c %s {qp} 2>/dev/null); '
            'case "$n" in ""|*[!0-9]*) s=unknown;; *) s=$n;; esac; fi; '
            f"printf 'ITEM|{key}|%s\\n' \"$s\""
        )
    for key, a, b in COMPARISONS:
        qa, qb = _q(a), _q(b)
        lines.append(
            f'if [ -L {qa} ] || [ -L {qb} ]; then s=unknown; '
            f'elif [ ! -f {qa} ] || [ ! -f {qb} ]; then s=missing; '
            'elif ! command -v cmp >/dev/null 2>&1; then s=unknown; '
            f'else cmp -s {qa} {qb} 2>/dev/null; r=$?; '
            'case "$r" in 0) s=same;; 1) s=different;; *) s=unknown;; esac; fi; '
            f"printf 'ITEM|{key}|%s\\n' \"$s\""
        )
    for key, a, b in MIRRORS:
        qa, qb = _q(a), _q(b)
        lines.append(
            f'if [ -L {qa} ] || [ -L {qb} ]; then s=unknown; '
            f'elif [ ! -d {qa} ] || [ ! -d {qb} ]; then s=missing; '
            'elif ! command -v stat >/dev/null 2>&1; then s=unknown; '
            f'else x=$(stat -c %d:%i {qa} 2>/dev/null); '
            f'y=$(stat -c %d:%i {qb} 2>/dev/null); '
            'case "$x:$y" in :|*::|::*|*[!0-9:]*) s=unknown;; *) '
            'if [ -n "$x" ] && [ -n "$y" ] && [ "$x" = "$y" ]; '
            'then s=yes; else s=no; fi;; esac; fi; '
            f"printf 'ITEM|{key}|%s\\n' \"$s\""
        )
    lines.append("printf 'END|LANG_TRACE_2\\n'")
    return '\n'.join(lines)


@dataclass(frozen=True)
class LanguageTrace:
    inventory: LanguageInventory
    items: tuple[tuple[str, str], ...]

    def text(self, lang: str = 'ru') -> str:
        ru = lang != 'en'
        heading = ('BE6500 RN02 / 1.0.64 — углублённая диагностика RU/EN (ТОЛЬКО ЧТЕНИЕ)'
                   if ru else 'BE6500 RN02 / 1.0.64 — detailed RU/EN diagnostics (READ-ONLY)')
        lines = [heading, 'protocol=LANG_TRACE_2', 'router_write=NONE',
                 'SECRET_VALUES=NOT_COLLECTED', 'script_executed=NO',
                 'rechecked_inventory=YES', '',
                 'SCRIPT MARKERS (presence only):']
        for key, value in self.items[:len(MARKERS)]:
            lines.append(f'  {key} = {value}')
        lines.extend(['', 'LANGUAGE FILE SIZES (bytes or missing/unknown):'])
        for key, value in self.items[len(MARKERS):len(MARKERS) + len(LANG_FILES)]:
            lines.append(f'  {key} = {value}')
        lines.extend(['', 'COMPARISON OF STAGED AND ACTIVE FILES:'])
        for key, value in self.items[len(MARKERS) + len(LANG_FILES):len(MARKERS) + len(LANG_FILES) + len(COMPARISONS)]:
            lines.append(f'  {key} = {value}')
        lines.extend(['', 'MIRROR / ACTIVE DIRECTORY INODE IDENTITY:'])
        for key, value in self.items[-len(MIRRORS):]:
            lines.append(f'  {key} = {value}')
        lines.extend(['', 'PREVIOUS INVENTORY FLAGS:'])
        for key in ('firewall_lang', 'firewall_lang_path', 'firewall_lang_enabled',
                    'mount_luci', 'mount_xq', 'firewall_ssh_ours'):
            lines.append(f'  {key} = {dict(self.inventory.flags)[key]}')
        lines.extend(['',
          ('ВАЖНО: наличие меток не доказывает происхождение скрипта и не разрешает удаление. '
           'Совпадение inode подтверждает один каталог, но не само по себе безопасность отключения. '
           'Три заводских китайских языка, SSH/root, сеть и прошивка не изменялись.'
           if ru else
           'IMPORTANT: script markers do not prove provenance or permit deletion. '
           'Matching inodes indicate a shared directory, not that unmounting is safe. '
           'Three factory Chinese variants, SSH/root, networking, firmware unchanged.'),
          ('Для визуальных испытаний отключите Translate Mi и перевод Chrome.' if ru else
           'Disable Translate Mi and Chrome translation for visual verification.')])
        return '\n'.join(lines) + '\n'


def parse_trace(output: str, inventory: LanguageInventory) -> LanguageTrace:
    if not isinstance(output, str) or '\x00' in output or len(output) > 4096:
        raise SafetyError('Углублённая диагностика языков: недопустимый ответ.')
    lines = output.splitlines()
    if (len(lines) != len(KEYS) + 2 or lines[0] != 'BEGIN|LANG_TRACE_2'
            or lines[-1] != 'END|LANG_TRACE_2'):
        raise SafetyError('Углублённая диагностика языков: неполный ответ.')
    items = []
    for i, key in enumerate(KEYS):
        parts = lines[i + 1].split('|')
        if len(parts) != 3 or parts[:2] != ['ITEM', key]:
            raise SafetyError('Углублённая диагностика языков: неожиданное поле.')
        value = parts[2]
        if i < len(MARKERS):
            accepted = value in SIMPLE
        elif i < len(MARKERS) + len(LANG_FILES):
            accepted = (value in {'missing','unknown'} or
                        (SIZE.fullmatch(value) is not None and int(value) <= 33554432))
        elif i < len(MARKERS) + len(LANG_FILES) + len(COMPARISONS):
            accepted = value in COMPARE
        else:
            accepted = value in SIMPLE
        if not accepted:
            raise SafetyError('Углублённая диагностика языков: неправильное значение.')
        items.append((key, value))
    return LanguageTrace(inventory, tuple(items))


def inspect_language_trace(session, verified_web=None) -> LanguageTrace:
    """Repeat stage-1 root/identity preflight, then run one bounded trace probe."""
    inventory = inspect_language_inventory(session, verified_web=verified_web)
    rc, output, err = session.run(build_command(), timeout=30, limit=4096)
    if rc != 0 or err.strip():
        raise SafetyError('Углублённая диагностика языков не завершена; результаты не используются.')
    return parse_trace(output, inventory)
