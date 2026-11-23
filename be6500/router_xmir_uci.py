"""Stage 9F — metadata-only audit of *allowlisted* language UCI state.

No UCI content or arbitrary values leave the router. In particular, neither
firewall.be6500_ssh values nor any unknown UCI values are read into a report.
It is NOT a configuration backup and cannot authorize deletion or rollback.
"""
from __future__ import annotations

from dataclasses import dataclass

from .core import SafetyError
from .router_xmir_signature import inspect_signature, SignatureReport

PROTOCOL = 'XMIR_UCI_9F'
MAX_WIRE = 1600
# Ordered, public, categorical report fields: never accept user supplied keys.
FIELDS = (
    ('luci_languages_section', ('internal', 'other', 'absent')),
    ('luci_ru', ('present', 'absent')),
    ('luci_en', ('present', 'absent')),
    ('luci_main_lang', ('ru', 'en', 'zh_cn', 'zh_hk', 'zh_tw',
                        'zh-cn', 'zh-hk', 'zh-tw', 'other', 'absent')),
    ('firewall_lang_section', ('include', 'other', 'absent')),
    ('firewall_lang_path', ('expected', 'other', 'absent')),
    ('firewall_lang_enabled', ('yes', 'no', 'other', 'absent')),
    ('firewall_lang_type', ('script', 'other', 'absent')),
    ('firewall_lang_reload', ('yes', 'no', 'other', 'absent')),
    ('firewall_lang_options', ('known_only', 'extra', 'unknown')),
    ('luci_language_options', ('known_only', 'extra', 'unknown')),
    ('pending_luci', ('clean', 'dirty', 'unknown')),
    ('pending_firewall', ('clean', 'dirty', 'unknown')),
    ('ssh_hook_present', ('yes', 'no')),
)


def build_command() -> str:
    """All UCI results are reduced to tiny enums inside the router's shell.

    SSH exec is kept short for older Dropbear. No config content, free-form
    string, path, or text blob is serialized to the client.
    """
    lines = [
        'command -v uci >/dev/null 2>&1 || exit 11',
        'command -v awk >/dev/null 2>&1 || exit 12',
        f"printf 'BEGIN|{PROTOCOL}\\n'",
        'q() {',
        '  k=$1; obj=$2; kind=$3',
        '  v=$(uci -q get "$obj" 2>/dev/null); r=$?',
        '  if [ "$r" -ne 0 ]; then s=absent',
        '  else',
        '    case "$kind:$v" in',
        '      sec:internal|sec:include|lang:ru|lang:en|lang:zh_cn|lang:zh_hk|lang:zh_tw|lang:zh-cn|lang:zh-hk|lang:zh-tw|patch:script) s=$v ;;',
        "      path:/etc/crontabs/patches/lang_patch.sh) s=expected ;;",
        '      bool:1) s=yes ;; bool:0) s=no ;;',
        '      exists:*) s=present ;;',
        '      *) s=other ;;',
        '    esac',
        '  fi',
        '  printf "KEY|%s|%s\\n" "$k" "$s"',
        '}',
        "q luci_languages_section luci.languages sec",
        "q luci_ru luci.languages.ru exists",
        "q luci_en luci.languages.en exists",
        "q luci_main_lang luci.main.lang lang",
        "q firewall_lang_section firewall.auto_lang_patch sec",
        "q firewall_lang_path firewall.auto_lang_patch.path path",
        "q firewall_lang_enabled firewall.auto_lang_patch.enabled bool",
        "q firewall_lang_type firewall.auto_lang_patch.type patch",
        "q firewall_lang_reload firewall.auto_lang_patch.reload bool",
        'options() {',
        '  k=$1; obj=$2; allowed=$3',
        '  raw=$(uci -q show "$obj" 2>/dev/null); r=$?',
        '  if [ "$r" -ne 0 ] || [ -z "$raw" ]; then s=unknown',
        '  else',
        '    s=$(printf "%s\\n" "$raw" | awk -F= -v a="$allowed" '\
            "'BEGIN {n=0} {if (index(a, \"|\" $1 \"|\") == 0) n++} END {if(n) print \"extra\"; else print \"known_only\"}')",
        '  fi',
        '  printf "KEY|%s|%s\\n" "$k" "$s"',
        '}',
        "options firewall_lang_options firewall.auto_lang_patch '|firewall.auto_lang_patch|firewall.auto_lang_patch.path|firewall.auto_lang_patch.enabled|firewall.auto_lang_patch.type|firewall.auto_lang_patch.reload|'",
        "options luci_language_options luci.languages '|luci.languages|luci.languages.ru|luci.languages.en|'",
        'pending() {',
        '  k=$1; pkg=$2',
        '  raw=$(uci -q changes "$pkg" 2>/dev/null); r=$?',
        '  if [ "$r" -ne 0 ]; then s=unknown',
        '  elif [ -n "$raw" ]; then s=dirty; else s=clean; fi',
        '  printf "KEY|%s|%s\\n" "$k" "$s"',
        '}',
        'pending pending_luci luci',
        'pending pending_firewall firewall',
        'if uci -q get firewall.be6500_ssh >/dev/null 2>&1; then s=yes; else s=no; fi',
        "printf 'KEY|ssh_hook_present|%s\\n' \"$s\"",
        f"printf 'END|{PROTOCOL}\\n'",
    ]
    result = '\n'.join(lines)
    # Still much shorter than the long command which old Dropbear rejected.
    if len(result.encode('ascii')) > 6000:
        raise RuntimeError('Stage 9F SSH command budget exceeded')
    return result


@dataclass(frozen=True)
class UciAudit:
    fields: tuple[tuple[str, str], ...]
    signature: SignatureReport

    def text(self, lang='ru') -> str:
        ru = lang != 'en'
        lines = [
            ('BE6500 RN02 / 1.0.64 — XMiR: языковые настройки UCI (ТОЛЬКО ЧТЕНИЕ)'
             if ru else 'BE6500 RN02 / 1.0.64 — XMiR: language UCI metadata (READ ONLY)'),
            f'protocol={PROTOCOL}',
            'router_write=NONE', 'config_values_exported=NO', 'ssh_values_exported=NO',
            'secrets_collected=NO', 'uci_snapshot_complete=NO',
            'cleanup_authorized=NO', 'rollback_ready=NO', '',
            ('КЛАССЫ ТОЛЬКО РАЗРЕШЁННЫХ ПОЛЕЙ:' if ru else 'ALLOWLISTED VALUE CLASSES ONLY:'),
        ]
        for k, v in self.fields:
            lines.append(f'  {k}: {v}')
        lines += ['', (
            'Это только проверка структуры. Значения имён языков, неизвестных опций и конфигурация SSH НЕ сохранялись. '
            'Для очистки нужен отдельный проверенный точный снимок UCI и испытанный аварийный откат.'
            if ru else
            'Structure only. Language labels, unknown options and SSH configuration were NOT saved. '
            'Cleanup requires a separate exact verified UCI backup and tested emergency rollback.'),
            ('На роутере ничего не изменено.' if ru else 'No router changes were made.')]
        return '\n'.join(lines) + '\n'


def parse_reply(raw: str, signature: SignatureReport) -> UciAudit:
    if not isinstance(signature, SignatureReport):
        raise SafetyError('Этап 9F: проверка 9D отсутствует.')
    if (not isinstance(raw, str) or len(raw) > MAX_WIRE or '\x00' in raw or '\ufffd' in raw):
        raise SafetyError('Этап 9F: недопустимый ответ.')
    rows = raw.splitlines()
    if (len(rows) != len(FIELDS) + 2 or rows[0] != f'BEGIN|{PROTOCOL}'
            or rows[-1] != f'END|{PROTOCOL}'):
        raise SafetyError('Этап 9F: ответ неполный или изменён.')
    pairs = []
    for (key, allowed), row in zip(FIELDS, rows[1:-1]):
        parts = row.split('|')
        if len(parts) != 3 or parts[:2] != ['KEY', key] or parts[2] not in allowed:
            raise SafetyError('Этап 9F: обнаружены неизвестные поля или значения.')
        pairs.append((key, parts[2]))
    return UciAudit(tuple(pairs), signature)


def inspect_uci(session, verified_web=None) -> UciAudit:
    before = inspect_signature(session, verified_web=verified_web)
    # We only analyze the already proven legacy layout; no exploratory reads.
    if (len(before.matches) != 2 or not all(
        state == 'single' and root == 'yes' and fs == 'tmpfs'
        and same == 'yes' and mstate == 'directory' and marker == 'file'
        for _, state, root, fs, same, mstate, marker in before.matches
    )):
        raise SafetyError('Этап 9F: временные каталоги XMiR не подтверждены.')
    try:
        rc, raw, err = session.run(build_command(), timeout=40, limit=MAX_WIRE)
    except Exception:
        raise SafetyError('Этап 9F: SSH не завершил проверку; никаких выводов нет.') from None
    if rc != 0 or err.strip():
        raise SafetyError('Этап 9F: получение UCI-метаданных не завершено.')
    report = parse_reply(raw, before)
    after = inspect_signature(session, verified_web=verified_web)
    if before != after:
        raise SafetyError('Этап 9F: XMiR/SSH изменился во время проверки; результат отброшен.')
    return report
