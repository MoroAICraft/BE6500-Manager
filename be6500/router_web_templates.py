"""BE6500 RN02/1.0.64 stage 4: strictly limited, read-only template audit.

Exactly seven public web UI source templates, based on XMiR install_lang.py.
No recursive file traversal, requests to router web API, configuration reads,
private data, arbitrary paths, file writes, remote script execution, or mounts.
The sole destination for exported bytes is a ZIP explicitly selected on the PC.
Source templates may contain embedded firmware implementation details; inspect
before sharing them, even though no runtime credentials are intentionally read.
"""
from __future__ import annotations
from dataclasses import dataclass
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

from .core import SafetyError
from .router_language_trace import inspect_language_trace

PROTOCOL = 'LANG_TEMPLATES_4'
MAX_TEMPLATE = 256 * 1024
MAX_TOTAL = 1024 * 1024
# Fixed allowlist from XMiR-Patcher's public-facing web language patcher.
ROOT = '/usr/lib/lua/luci/view/web/'
TEMPLATES = (
    ('index', 'index.htm'),
    ('apindex', 'apindex.htm'),
    ('g_js', 'inc/g.js.htm'),
    ('header', 'inc/header.htm'),
    ('sysinfo', 'inc/sysinfo.htm'),
    ('wancheck', 'inc/wanCheck.js.htm'),
    ('iptv', 'setting/iptv.htm'),
)
KEYS = tuple(k for k, _ in TEMPLATES)
SHA = re.compile(r'[0-9a-f]{64}\Z')
BASE64 = re.compile(r'[A-Za-z0-9+/=\r\n]*\Z')
SIZES = re.compile(r'(?:0|[1-9][0-9]{0,6})\Z')


def _path(key: str) -> str:
    matches = [ROOT + name for k, name in TEMPLATES if k == key]
    if len(matches) != 1:
        raise SafetyError('Неизвестный файл веб-интерфейса.')
    return matches[0]


def build_inventory_command() -> str:
    lines = [
        'command -v stat >/dev/null 2>&1 || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        f"printf 'BEGIN|{PROTOCOL}|SCAN\\n'",
    ]
    for key, _ in TEMPLATES:
        q = "'" + _path(key) + "'"
        lines += [
            f'if [ -L {q} ]; then v=link; '
            f'elif [ ! -e {q} ]; then v=missing; '
            f'elif [ ! -f {q} ]; then v=other; '
            f'elif [ ! -r {q} ]; then v=unreadable; else '
            f'n=$(stat -c %s {q} 2>/dev/null); '
            f'case "$n" in ""|*[!0-9]*) v=unknown;; *) '
            f'if [ "$n" -eq 0 ] || [ "$n" -gt {MAX_TEMPLATE} ]; then v=oversize; '
            f'else t=$(sha256sum {q} 2>/dev/null); set -- $t; h=$1; '
            f'case "$h" in ""|*[!0-9a-f]*) v=unknown;; *) '
            f'if [ "${{#h}}" -eq 64 ]; then v="ok|$n|$h"; else v=unknown; fi;; esac; '
            f'fi;; esac; fi; printf \'ITEM|{key}|%s\\n\' "$v"'
        ]
    lines.append(f"printf 'END|{PROTOCOL}|SCAN\\n'")
    return '\n'.join(lines)


@dataclass(frozen=True)
class TemplateMetadata:
    key: str
    state: str
    size: int = 0
    sha256: str = ''


@dataclass(frozen=True)
class TemplateInventory:
    entries: tuple[TemplateMetadata, ...]

    def text(self, lang='ru'):
        ru = lang != 'en'
        lines = [
            ('BE6500 RN02 / 1.0.64 — шаблоны веб-интерфейса (ТОЛЬКО ЧТЕНИЕ)' if ru
             else 'BE6500 RN02 / 1.0.64 — web UI templates (READ-ONLY)'),
            f'protocol={PROTOCOL}', 'router_write=NONE',
            'source=XMiR fixed template allowlist',
            'contents_read=HASH_ONLY', 'files_exported=NO', '',
        ]
        for ent in self.entries:
            if ent.state == 'ok':
                lines.append(f'{ent.key}: ok, {ent.size} bytes, SHA256={ent.sha256}')
            else:
                lines.append(f'{ent.key}: {ent.state}')
        lines += ['',
            ('Отчёт не включает исходный текст, пароли или содержимое конфигураций. '
             'Отсутствующие файлы не считаются ошибкой прошивки.' if ru else
             'The report contains no source text, credentials or config contents. '
             'Missing templates do not indicate firmware failure.'),
            ('Для следующего анализа можно отдельно сохранить разрешённые шаблоны в ZIP на ПК. '
             'Не отправляйте архив публично без просмотра содержимого.' if ru else
             'Allowed templates can be exported to a local ZIP separately. '
             'Review the archive before sharing publicly.'),
        ]
        return '\n'.join(lines) + '\n'


def parse_inventory(reply: str) -> TemplateInventory:
    if not isinstance(reply, str) or len(reply) > 2048 or '\x00' in reply or '\ufffd' in reply:
        raise SafetyError('Неверный объём ответа при проверке шаблонов.')
    rows = reply.splitlines()
    if (len(rows) != len(TEMPLATES) + 2 or
        rows[0] != f'BEGIN|{PROTOCOL}|SCAN' or rows[-1] != f'END|{PROTOCOL}|SCAN'):
        raise SafetyError('Неверные границы ответа проверки шаблонов.')
    entries = []
    for (key, _), line in zip(TEMPLATES, rows[1:-1]):
        parts = line.split('|')
        if len(parts) not in (3, 5) or parts[:2] != ['ITEM', key]:
            raise SafetyError('Некорректный формат перечня шаблонов.')
        state = parts[2]
        if state == 'ok':
            if len(parts) != 5 or not SIZES.fullmatch(parts[3]) or not SHA.fullmatch(parts[4]):
                raise SafetyError('Неверная длина или контрольная сумма шаблона.')
            size = int(parts[3])
            if not 1 <= size <= MAX_TEMPLATE:
                raise SafetyError('Файл веб-интерфейса превышает допустимый размер.')
            entries.append(TemplateMetadata(key, state, size, parts[4]))
        elif state in ('missing', 'link', 'other', 'unreadable', 'unknown', 'oversize') and len(parts) == 3:
            entries.append(TemplateMetadata(key, state))
        else:
            raise SafetyError('Непредусмотренное состояние шаблона.')
    return TemplateInventory(tuple(entries))


def inspect_web_templates(session, verified_web=None) -> TemplateInventory:
    # Full previous stage checks: verified root/identity + old RU/EN context.
    inspect_language_trace(session, verified_web=verified_web)
    rc, out, err = session.run(build_inventory_command(), timeout=35, limit=2048)
    if rc != 0 or err.strip():
        raise SafetyError('Не удалось закончить проверку шаблонов (без изменений).')
    return parse_inventory(out)


def build_export_command(meta: TemplateMetadata) -> str:
    if not isinstance(meta, TemplateMetadata) or meta.key not in KEYS or meta.state != 'ok':
        raise SafetyError('Нельзя экспортировать неизвестный шаблон.')
    if not (1 <= meta.size <= MAX_TEMPLATE) or not SHA.fullmatch(meta.sha256):
        raise SafetyError('Параметры шаблона не прошли проверку.')
    p = "'" + _path(meta.key) + "'"
    return '\n'.join([
        'command -v base64 >/dev/null 2>&1 || exit 11',
        'command -v stat >/dev/null 2>&1 || exit 12',
        'command -v sha256sum >/dev/null 2>&1 || exit 13',
        f'[ ! -L {p} ] && [ -f {p} ] && [ -r {p} ] || exit 14',
        f'[ "$(stat -c %s {p} 2>/dev/null)" = "{meta.size}" ] || exit 15',
        f't=$(sha256sum {p} 2>/dev/null); set -- $t; [ "$1" = "{meta.sha256}" ] || exit 16',
        f"printf 'BEGIN|{PROTOCOL}|DATA|{meta.key}|{meta.size}|{meta.sha256}\\n'",
        f'base64 {p} || exit 17',
        f't=$(sha256sum {p} 2>/dev/null); set -- $t; [ "$1" = "{meta.sha256}" ] || exit 18',
        f"printf '\\nEND|{PROTOCOL}|DATA|{meta.key}\\n'",
    ])


def parse_template(meta: TemplateMetadata, reply: str) -> bytes:
    if not isinstance(meta, TemplateMetadata) or meta.state != 'ok' or meta.key not in KEYS:
        raise SafetyError('Неверная метаинформация шаблона.')
    maxlen = ((meta.size + 2) // 3) * 4 + meta.size // 30 + 2048
    if not isinstance(reply, str) or len(reply) > maxlen or '\x00' in reply or '\ufffd' in reply:
        raise SafetyError('Недопустимый объём данных шаблона.')
    start = f'BEGIN|{PROTOCOL}|DATA|{meta.key}|{meta.size}|{meta.sha256}\n'
    end = f'\nEND|{PROTOCOL}|DATA|{meta.key}\n'
    if not reply.startswith(start) or not reply.endswith(end):
        raise SafetyError('Ошибка формата передачи шаблона.')
    encoded = reply[len(start):-len(end)]
    if not BASE64.fullmatch(encoded):
        raise SafetyError('Недопустимое кодирование шаблона.')
    try:
        raw = base64.b64decode(encoded.replace('\n', '').replace('\r', ''), validate=True)
    except (binascii.Error, ValueError):
        raise SafetyError('Ошибка декодирования шаблона.') from None
    if len(raw) != meta.size or hashlib.sha256(raw).hexdigest() != meta.sha256:
        raise SafetyError('Шаблон изменился или повредился при передаче.')
    return raw


@dataclass(frozen=True)
class TemplateBundle:
    inventory: TemplateInventory
    files: tuple[tuple[str, bytes], ...]


def collect_web_templates(session, verified_web=None) -> TemplateBundle:
    before = inspect_web_templates(session, verified_web=verified_web)
    available = [e for e in before.entries if e.state == 'ok']
    if not available or sum(e.size for e in available) > MAX_TOTAL:
        raise SafetyError('Нет подходящих шаблонов или превышено ограничение на общий размер.')
    files = []
    for meta in available:
        limit = ((meta.size + 2)//3)*4 + meta.size//30 + 2048
        rc, out, err = session.run(build_export_command(meta), timeout=40, limit=limit)
        if rc != 0 or err.strip():
            raise SafetyError('Чтение одного из шаблонов не завершено; ZIP не создан.')
        files.append((meta.key, parse_template(meta, out)))
    after = inspect_web_templates(session, verified_web=verified_web)
    if after != before:
        raise SafetyError('Состояние шаблонов изменилось; результат экспорта отброшен.')
    return TemplateBundle(before, tuple(files))


def save_web_templates(bundle: TemplateBundle, filename: str | Path) -> Path:
    if not isinstance(bundle, TemplateBundle):
        raise SafetyError('Неправильный формат экспортного комплекта.')
    dst = Path(filename)
    if dst.suffix.lower() != '.zip' or not dst.parent.is_dir():
        raise SafetyError('Укажите существующую папку и имя ZIP.')
    metas = {e.key: e for e in bundle.inventory.entries if e.state == 'ok'}
    if not metas or len(bundle.files) != len(metas) or len(set(k for k, _ in bundle.files)) != len(metas):
        raise SafetyError('Не хватает файлов для ZIP.')
    total = 0
    for key, raw in bundle.files:
        if key not in metas or not isinstance(raw, bytes):
            raise SafetyError('Недопустимый файл шаблона.')
        meta = metas[key]
        if len(raw) != meta.size or hashlib.sha256(raw).hexdigest() != meta.sha256:
            raise SafetyError('Ошибка контрольной суммы файла шаблона.')
        total += len(raw)
    if total > MAX_TOTAL:
        raise SafetyError('Общий объём шаблонов превышает лимит.')
    manifest = {
        'protocol': PROTOCOL, 'router_write': 'NONE',
        'target': 'Xiaomi BE6500 RN02 / MiWiFi 1.0.64',
        'warning': 'Router firmware source templates. Inspect before sharing; no config or private files intentionally read.',
        'files': {name: {'size': metas[key].size, 'sha256': metas[key].sha256}
                  for key, name in TEMPLATES if key in metas},
        'skipped': {name: next(e.state for e in bundle.inventory.entries if e.key == key)
                    for key, name in TEMPLATES if key not in metas},
    }
    fd, tmp = tempfile.mkstemp(prefix='.be6500-webui-', suffix='.tmp', dir=dst.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for key, raw in bundle.files:
                z.writestr('templates/' + dict(TEMPLATES)[key], raw)
            z.writestr('manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
            z.writestr('README_RU.txt',
                'Экспортированы только заранее разрешённые исходные шаблоны веб-интерфейса.\n'
                'Настройки и ключи не запрашивались. Однако перед передачей архива\n'
                'третьим лицам просмотрите файлы: это исходники прошивки.\n'
                'На роутере ничего не изменено.\n')
        with zipfile.ZipFile(tmp) as z:
            if z.testzip() is not None:
                raise SafetyError('ZIP не прошёл проверку.')
        os.replace(tmp, dst)
        return dst
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass
