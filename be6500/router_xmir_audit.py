"""Stage 9A — strictly read-only legacy XMiR ownership preflight.

A *hash inventory*, not an uninstaller. No shell file content is returned,
no file is copied, and no cleanup/install/rollback operation is included.
Paths are compiled-in constants. The upstream language inventory verifies
RN02/1.0.64 and root SSH before this bounded inspection.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

from .core import SafetyError
from .router_language_diagnostics import inspect_language_inventory, LanguageInventory

PROTOCOL = 'XMIR_PREFLIGHT_9A'
MAX_FILE = 512 * 1024
MAX_WIRE = 6144

# Never add files containing passwords, keys, network configuration, SN or MAC.
# The backup files are hashed only; their contents must never enter the report.
FILES = (
    ('old_script', '/etc/crontabs/patches/lang_patch.sh'),
    ('old_backup_main_lang', '/etc/crontabs/patches/lang_backup/main_lang'),
    ('old_backup_sysinfo', '/etc/crontabs/patches/lang_backup/sysinfo.htm'),
    ('old_backup_fw_stable', '/etc/crontabs/patches/lang_backup/fw_stable'),
    ('old_backup_ru', '/etc/crontabs/patches/lang_backup/base.ru.lmo'),
    ('old_backup_en', '/etc/crontabs/patches/lang_backup/base.en.lmo'),
    ('stage_ru', '/etc/crontabs/patches/base.ru.lmo'),
    ('stage_en', '/etc/crontabs/patches/base.en.lmo'),
    ('active_ru', '/usr/lib/lua/luci/i18n/base.ru.lmo'),
    ('active_en', '/usr/lib/lua/luci/i18n/base.en.lmo'),
    ('active_sysinfo', '/usr/lib/lua/luci/view/web/inc/sysinfo.htm'),
)
MOUNTS = (
    ('luci_mount', '/usr/lib/lua/luci'),
    ('xiaoqiang_mount', '/usr/share/xiaoqiang'),
)
VALID_DIGEST = re.compile(r'[0-9a-f]{64}\Z')
VALID_SIZE = re.compile(r'(?:0|[1-9][0-9]{0,6})\Z')
STATIC_STATES = frozenset({'absent', 'link', 'other', 'unreadable', 'oversize', 'unstable'})
MOUNT_STATES = frozenset({'absent', 'single', 'multiple', 'unknown'})


def _quote_const(path: str) -> str:
    if not path.startswith('/') or not re.fullmatch(r'[A-Za-z0-9_./-]+', path) or '..' in path:
        raise RuntimeError('Invalid compiled-in path')
    return "'" + path + "'"


def build_command() -> str:
    """Short fixed POSIX-sh audit; keep below small Dropbear exec limits.

    Previous 9A repeated the hash logic 11 times and produced a >10 KB SSH
    exec request. Some Dropbear builds reject long exec command strings.
    This version sends one fixed function and literal, validated arguments.
    """
    lines = [
        'command -v stat >/dev/null 2>&1 || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        '[ -r /proc/mounts ] || exit 13',
        f"printf 'BEGIN|{PROTOCOL}\\n'",
        'probe() {',
        '  k=$1; p=$2',
        '  if [ -L "$p" ]; then s=link',
        '  elif [ ! -e "$p" ]; then s=absent',
        '  elif [ ! -f "$p" ]; then s=other',
        '  elif [ ! -r "$p" ]; then s=unreadable',
        '  else',
        '    n=$(stat -c %s "$p" 2>/dev/null) || exit 21',
        '    case "$n" in ""|*[!0-9]*) exit 22 ;; esac',
        f'    if [ "$n" -gt {MAX_FILE} ]; then s=oversize',
        '    else',
        '      a=$(sha256sum "$p" 2>/dev/null) || exit 23',
        '      b=$(sha256sum "$p" 2>/dev/null) || exit 24',
        '      n2=$(stat -c %s "$p" 2>/dev/null) || exit 25',
        '      h=${a%% *}; h2=${b%% *}',
        '      if [ "$h" != "$h2" ] || [ "$n" != "$n2" ]; then s=unstable',
        '      else s="file|$n|$h"; fi',
        '    fi',
        '  fi',
        '  printf "FILE|%s|%s\\n" "$k" "$s"',
        '}',
    ]
    for key, path in FILES:
        if not re.fullmatch(r'[a-z_]+', key):
            raise RuntimeError('Invalid compiled-in key')
        lines.append(f"probe '{key}' {_quote_const(path)}")
    # Reading /proc/mounts is metadata only. Never reveal sources/options.
    lines += [
        'cl=0; cx=0',
        'while IFS=" " read -r device dest fstype opts dump pass; do',
        '  case "$dest" in',
        "    '/usr/lib/lua/luci') cl=$((cl+1)) ;;",
        "    '/usr/share/xiaoqiang') cx=$((cx+1)) ;;",
        '  esac',
        'done < /proc/mounts',
        'case "$cl" in 0) sl=absent ;; 1) sl=single ;; *) sl=multiple ;; esac',
        'case "$cx" in 0) sx=absent ;; 1) sx=single ;; *) sx=multiple ;; esac',
        "printf 'MOUNT|luci_mount|%s\\n' \"$sl\"",
        "printf 'MOUNT|xiaoqiang_mount|%s\\n' \"$sx\"",
        f"printf 'END|{PROTOCOL}\\n'",
    ]
    cmd = '\n'.join(lines)
    if len(cmd.encode('ascii')) > 4096:
        raise RuntimeError('Stage 9A SSH command exceeds strict size budget')
    return cmd


@dataclass(frozen=True)
class XmirPreflight:
    inventory: LanguageInventory
    files: tuple[tuple[str, str, int, str], ...]
    mounts: tuple[tuple[str, str], ...]

    def text(self, lang: str = 'ru') -> str:
        ru = lang != 'en'
        lines = [
            ('BE6500 RN02 / 1.0.64 — XMiR: проверка перед очисткой (ТОЛЬКО ЧТЕНИЕ)'
             if ru else 'BE6500 RN02 / 1.0.64 — XMiR cleanup preflight (READ ONLY)'),
            f'protocol={PROTOCOL}', 'router_write=NONE', 'router_delete=NONE',
            'files_exported=NO', 'file_contents_exported=NO',
            'scripts_executed=NO', 'secrets_collected=NO',
            'cleanup_authorized=NO', 'rollback_ready=NO', '',
            ('ИЗВЕСТНЫЕ ФАЙЛЫ (содержимое не передаётся):' if ru else
             'KNOWN FILES (no contents transmitted):'),
        ]
        for key, status, size, digest in self.files:
            if status == 'file':
                lines.append(f'  {key}: {size} bytes; SHA256={digest}')
            else:
                lines.append(f'  {key}: {status}')
        lines.extend(['', ('МОНТИРОВАНИЯ (только число совпадений по точным путям):' if ru else
                            'MOUNTS (exact target match count classes only):')])
        for key, state in self.mounts:
            lines.append(f'  {key}: {state}')
        flags = dict(self.inventory.flags)
        lines += ['', ('УЖЕ ПРОВЕРЕННЫЕ ХУКИ / ЗАЩИТА SSH:' if ru else 'PRECHECKED HOOKS / SSH PROTECTION:')]
        for key in ('firewall_lang','firewall_lang_path','firewall_lang_enabled',
                    'cron_lang','boot_lang','luci_ru','luci_en','luci_lang',
                    'mount_luci','mount_xq','firewall_ssh_ours'):
            lines.append(f'  {key}: {flags[key]}')
        lines += ['', ('ЭТО НЕ РАЗРЕШЕНИЕ НА УДАЛЕНИЕ. Хеши не доказывают происхождение файлов;'
                       ' активное монтирование не раскрывает заводской файл под ним.' if ru else
                       'NOT AUTHORIZATION TO DELETE. Hashes do not establish ownership;'
                       ' active mounts do not expose the factory underlay.'),
                  ('НЕЛЬЗЯ запускать старый lang_uninstall.sh: резервные копии могли быть'
                   ' сделаны на предыдущей прошивке. Для будущего отката требуется'
                   ' эталон именно MiWiFi 1.0.64 и проверенная копия на ПК.' if ru else
                   'DO NOT run old lang_uninstall.sh: backups may belong to older firmware.'
                   ' Cleanup needs a validated MiWiFi 1.0.64 baseline and PC backup.'),
                  ('Никакие файлы, монтирования, SSH/root и настройки не менялись.' if ru else
                   'No router files, mounts, SSH/root or settings were changed.')]
        return '\n'.join(lines) + '\n'


def parse_preflight(output: str, inventory: LanguageInventory) -> XmirPreflight:
    if (not isinstance(inventory, LanguageInventory) or not isinstance(output, str)
            or len(output) > MAX_WIRE or '\x00' in output or '\ufffd' in output):
        raise SafetyError('Этап 9А: неверные параметры ответа.')
    lines = output.splitlines()
    if (len(lines) != len(FILES)+len(MOUNTS)+2 or lines[0] != f'BEGIN|{PROTOCOL}'
            or lines[-1] != f'END|{PROTOCOL}'):
        raise SafetyError('Этап 9А: неполный отчёт диагностики.')
    results = []
    for (key, _), line in zip(FILES, lines[1:1+len(FILES)]):
        bits = line.split('|')
        if len(bits) == 5 and bits[:2] == ['FILE', key] and bits[2] == 'file':
            if not VALID_SIZE.fullmatch(bits[3]) or int(bits[3]) > MAX_FILE or not VALID_DIGEST.fullmatch(bits[4]):
                raise SafetyError('Этап 9А: неправильные метаданные файла.')
            results.append((key, 'file', int(bits[3]), bits[4]))
        elif len(bits) == 3 and bits[:2] == ['FILE', key] and bits[2] in STATIC_STATES:
            results.append((key, bits[2], 0, ''))
        else:
            raise SafetyError('Этап 9А: неожиданный файл или состояние.')
    mounts = []
    for (key, _), line in zip(MOUNTS, lines[1+len(FILES):-1]):
        bits = line.split('|')
        if len(bits) != 3 or bits[:2] != ['MOUNT', key] or bits[2] not in MOUNT_STATES:
            raise SafetyError('Этап 9А: неизвестное монтирование.')
        mounts.append((key,bits[2]))
    return XmirPreflight(inventory,tuple(results),tuple(mounts))


def inspect_xmir_preflight(session, verified_web=None) -> XmirPreflight:
    # Stage-1 guard permits a strictly scoped web+SSH identity fallback;
    # no additional privileged capability is granted by this fallback.
    before = inspect_language_inventory(session, verified_web=verified_web)
    try:
        rc,out,err = session.run(build_command(), timeout=45, limit=MAX_WIRE)
    except (OSError, EOFError) as exc:
        raise SafetyError('Этап 9А: SSH-соединение прервано при проверке; данных для очистки нет.') from None
    except Exception as exc:
        # Paramiko may signal rejected SSH exec with SSHException/ChannelException.
        # Do not expose raw remote exception text or any transport identifiers.
        if (type(exc).__module__.startswith('paramiko.') and
                type(exc).__name__ in ('SSHException', 'ChannelException')):
            raise SafetyError('Этап 9А: SSH-сервер отклонил диагностическую команду; данных для очистки нет.') from None
        raise
    if rc != 0 or err.strip():
        raise SafetyError('Этап 9А: проверка прервана; результат не принят.')
    result = parse_preflight(out,before)
    after = inspect_language_inventory(session, verified_web=verified_web)
    if before != after:
        raise SafetyError('Этап 9А: состояние хуков изменилось во время проверки.')
    return result
