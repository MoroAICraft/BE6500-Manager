"""Stage 5A/5B: bounded, read-only MiWiFi web UI static resource survey.

Every allowed path is a fixed URL-derived resource from the seven previously
exported web templates (MiWiFi RN02 1.0.64). No discovery traversal, reading
private configs, remotely writing, or executing existing router scripts.
A local ZIP contains source files ONLY after explicit user confirmation.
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

PROTOCOL = 'LANG_ASSETS_5'
MAX_ASSET = 512 * 1024
MAX_TOTAL = 2 * 1024 * 1024
# URL paths observed in the 7 exported templates. 7 dynamic <%=resource%>
# URLs resolve to /xiaoqiang/web/... on Xiaomi MiWiFi installations;
# plain /js/common.js remains under /www/js. The 0.1.39.25 diagnostic
# erroneously omitted the /xiaoqiang part and returned 7 missing files.
# These are still fixed CANDIDATE paths until verified by 5A on the real RN02.
# No recursive traversal, arbitrary input paths or remote mutation.
ASSETS = (
    ('index_css', 'web/css/index.css'),
    ('bc_css', 'web/css/bc.css'),
    ('qos_css', 'web/css/qos.css'),
    ('iptv_css', 'web/css/iptv.css'),
    ('wifi_css', 'web/css/wifi.css'),
    ('select_js', 'web/js/selectbeautify.js'),
    ('dialog_js', 'web/js/jquery.dialog.js'),
    ('common_js', 'js/common.js'),
)
KEYS = tuple(key for key, _ in ASSETS)
SHA = re.compile(r'[0-9a-f]{64}\Z')
SIZE_RE = re.compile(r'(?:0|[1-9][0-9]{0,6})\Z')
BASE64_RE = re.compile(r'[A-Za-z0-9+/=\r\n]*\Z')


def _path(key: str) -> str:
    matches = [rel for k, rel in ASSETS if key == k]
    if len(matches) != 1:
        raise SafetyError('Неизвестный ресурс веб-интерфейса.')
    rel = matches[0]
    if rel.startswith('web/'):
        return '/www/xiaoqiang/' + rel
    if rel == 'js/common.js':
        return '/www/' + rel
    raise SafetyError('Неизвестный тип статического ресурса.')


def build_inventory_command() -> str:
    """Only shell builtins, stat, sha256sum; no reads of file contents in output."""
    lines = [
        'command -v stat >/dev/null 2>&1 || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        f"printf 'BEGIN|{PROTOCOL}|SCAN\\n'",
    ]
    for key in KEYS:
        p = "'" + _path(key) + "'"
        lines.extend([
            f'if [ -L {p} ]; then v=link; '
            f'elif [ ! -e {p} ]; then v=missing; '
            f'elif [ ! -f {p} ]; then v=other; '
            f'elif [ ! -r {p} ]; then v=unreadable; else '
            f'n=$(stat -c %s {p} 2>/dev/null); '
            f'case "$n" in ""|*[!0-9]*) v=unknown;; *) '
            f'if [ "$n" -eq 0 ] || [ "$n" -gt {MAX_ASSET} ]; then v=oversize; '
            f'else t=$(sha256sum {p} 2>/dev/null); set -- $t; h=$1; '
            f'case "$h" in ""|*[!0-9a-f]*) v=unknown;; *) '
            f'if [ "${{#h}}" -eq 64 ]; then v="ok|$n|$h"; else v=unknown; fi;; esac; '
            f'fi;; esac; fi; printf \'ITEM|{key}|%s\\n\' "$v"'
        ])
    lines.append(f"printf 'END|{PROTOCOL}|SCAN\\n'")
    return '\n'.join(lines)


@dataclass(frozen=True)
class AssetMetadata:
    key: str
    state: str
    size: int = 0
    sha256: str = ''


@dataclass(frozen=True)
class AssetInventory:
    entries: tuple[AssetMetadata, ...]

    def text(self, lang='ru') -> str:
        ru = lang != 'en'
        header = ('BE6500 RN02 / 1.0.64 — CSS/JS ресурсы (ТОЛЬКО ЧТЕНИЕ)' if ru
                  else 'BE6500 RN02 / 1.0.64 — CSS/JS assets (READ-ONLY)')
        lines = [header, f'protocol={PROTOCOL}', 'router_write=NONE',
                 'source=7 exported web UI templates', 'file_contents=HASH_ONLY',
                 'files_exported=NO',
                 'css_js_root=/www/xiaoqiang (candidate)',
                 'common_js_root=/www (confirmed by stage 5)', '']
        for e in self.entries:
            if e.state == 'ok':
                lines.append(f'{e.key}: ok, {e.size} bytes, SHA256={e.sha256}')
            else:
                lines.append(f'{e.key}: {e.state}')
        lines.extend(['',
            ('Отсутствие файла не означает ошибку прошивки. Иные пути не перебирались.'
             if ru else 'Missing assets are not a firmware error. No alternate paths were probed.'),
            ('При отдельном экспорте CSS/JS необходимо проверить ZIP перед передачей другим людям.'
             if ru else 'Review any separately exported CSS/JS ZIP before sharing.'),
        ])
        return '\n'.join(lines) + '\n'


def parse_inventory(reply: str) -> AssetInventory:
    if not isinstance(reply, str) or len(reply) > 2600 or '\x00' in reply or '\ufffd' in reply:
        raise SafetyError('Недопустимый объём результатов инвентаризации ресурсов.')
    rows = reply.splitlines()
    if (len(rows) != len(ASSETS) + 2 or
            rows[0] != f'BEGIN|{PROTOCOL}|SCAN' or rows[-1] != f'END|{PROTOCOL}|SCAN'):
        raise SafetyError('Нарушены границы ответа инвентаризации ресурсов.')
    entries = []
    for (key, _), row in zip(ASSETS, rows[1:-1]):
        parts = row.split('|')
        if len(parts) not in (3, 5) or parts[:2] != ['ITEM', key]:
            raise SafetyError('Нарушен порядок или формат инвентаризации ресурсов.')
        state = parts[2]
        if state == 'ok':
            if len(parts) != 5 or not SIZE_RE.fullmatch(parts[3]) or not SHA.fullmatch(parts[4]):
                raise SafetyError('Недопустимый размер или SHA-256 ресурса.')
            size = int(parts[3])
            if not 1 <= size <= MAX_ASSET:
                raise SafetyError('Недопустимый размер ресурса.')
            entries.append(AssetMetadata(key, state, size, parts[4]))
        elif state in ('missing', 'link', 'other', 'unreadable', 'unknown', 'oversize') and len(parts) == 3:
            entries.append(AssetMetadata(key, state))
        else:
            raise SafetyError('Неизвестное состояние ресурса.')
    return AssetInventory(tuple(entries))


def inspect_web_assets(session, verified_web=None) -> AssetInventory:
    inspect_language_trace(session, verified_web=verified_web)
    rc, out, err = session.run(build_inventory_command(), timeout=40, limit=2600)
    if rc != 0 or err.strip():
        raise SafetyError('Сканирование CSS/JS не завершено; состояние неизвестно.')
    return parse_inventory(out)


def build_export_command(meta: AssetMetadata) -> str:
    if (not isinstance(meta, AssetMetadata) or meta.key not in KEYS or
            meta.state != 'ok' or not 1 <= meta.size <= MAX_ASSET or
            not SHA.fullmatch(meta.sha256)):
        raise SafetyError('Недопустимый ресурс для экспорта.')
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


def parse_asset(meta: AssetMetadata, reply: str) -> bytes:
    if (not isinstance(meta, AssetMetadata) or meta.key not in KEYS or
            meta.state != 'ok' or not 1 <= meta.size <= MAX_ASSET or
            not SHA.fullmatch(meta.sha256)):
        raise SafetyError('Неверные метаданные передаваемого ресурса.')
    maxlen = ((meta.size + 2) // 3) * 4 + meta.size // 30 + 2048
    if (not isinstance(reply, str) or len(reply) > maxlen or
            '\x00' in reply or '\ufffd' in reply):
        raise SafetyError('Недопустимый объём передаваемого ресурса.')
    start = f'BEGIN|{PROTOCOL}|DATA|{meta.key}|{meta.size}|{meta.sha256}\n'
    end = f'\nEND|{PROTOCOL}|DATA|{meta.key}\n'
    if not reply.startswith(start) or not reply.endswith(end):
        raise SafetyError('Недопустимые границы передачи ресурса.')
    encoded = reply[len(start):-len(end)]
    if not BASE64_RE.fullmatch(encoded):
        raise SafetyError('Недопустимые символы передаваемого ресурса.')
    try:
        raw = base64.b64decode(encoded.replace('\n','').replace('\r',''), validate=True)
    except (binascii.Error, ValueError):
        raise SafetyError('Нарушено кодирование ресурса.') from None
    if len(raw) != meta.size or hashlib.sha256(raw).hexdigest() != meta.sha256:
        raise SafetyError('Ресурс изменился или повредился при передаче.')
    return raw


@dataclass(frozen=True)
class AssetBundle:
    inventory: AssetInventory
    files: tuple[tuple[str, bytes], ...]


def collect_web_assets(session, verified_web=None) -> AssetBundle:
    before = inspect_web_assets(session, verified_web=verified_web)
    available = [e for e in before.entries if e.state == 'ok']
    if not available or sum(e.size for e in available) > MAX_TOTAL:
        raise SafetyError('Нет подходящих ресурсов или общий размер слишком велик.')
    files = []
    for meta in available:
        limit = ((meta.size + 2) // 3) * 4 + meta.size // 30 + 2048
        rc, out, err = session.run(build_export_command(meta), timeout=50, limit=limit)
        if rc != 0 or err.strip():
            raise SafetyError('Не удалось полностью прочитать ресурс; ZIP не создаётся.')
        files.append((meta.key, parse_asset(meta, out)))
    after = inspect_web_assets(session, verified_web=verified_web)
    if after != before:
        raise SafetyError('Ресурсы изменились между проверками; экспорт отменён.')
    return AssetBundle(before, tuple(files))


def save_web_assets(bundle: AssetBundle, filename: str | Path) -> Path:
    if not isinstance(bundle, AssetBundle):
        raise SafetyError('Некорректный комплект ресурсов.')
    dst = Path(filename)
    if dst.suffix.lower() != '.zip' or not dst.parent.is_dir():
        raise SafetyError('Укажите ZIP-файл в существующей папке.')
    metas = {e.key: e for e in bundle.inventory.entries if e.state == 'ok'}
    if not metas or len(bundle.files) != len(metas) or len({key for key, _ in bundle.files}) != len(metas):
        raise SafetyError('Неполный или повторяющийся набор ресурсов.')
    total = 0
    for key, raw in bundle.files:
        if key not in metas or not isinstance(raw, bytes):
            raise SafetyError('Недопустимый файл в комплекте.')
        meta = metas[key]
        if len(raw) != meta.size or hashlib.sha256(raw).hexdigest() != meta.sha256:
            raise SafetyError('Контрольная сумма ресурса не совпадает.')
        total += len(raw)
    if total > MAX_TOTAL:
        raise SafetyError('Превышен общий допустимый размер.')
    manifest = {
        'protocol': PROTOCOL,
        'target': 'Xiaomi BE6500 RN02 / MiWiFi 1.0.64',
        'router_write': 'NONE',
        'description': 'Fixed URL-derived CSS/JS, /www/xiaoqiang for web/ (candidate); /www for js/common.js (observed)',
        'review_warning': 'Static router firmware resources; inspect before sharing externally.',
        'files': {path: {'size': metas[key].size, 'sha256': metas[key].sha256}
                  for key, path in ASSETS if key in metas},
        'skipped': {path: next(e.state for e in bundle.inventory.entries if e.key == key)
                    for key, path in ASSETS if key not in metas},
    }
    fd, tmp = tempfile.mkstemp(prefix='.be6500-assets-', suffix='.tmp', dir=dst.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for key, raw in bundle.files:
                z.writestr('assets/' + dict(ASSETS)[key], raw)
            z.writestr('manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
            z.writestr('README_RU.txt',
                'Только разрешённые статические CSS/JS веб-интерфейса.\n'
                'Файлы настроек, ключи и пароли не запрашивались.\n'
                'Перед передачей третьим лицам просмотрите содержимое ZIP.\n'
                'На роутере только чтение; перевод не установлен и не изменён.\n')
        with zipfile.ZipFile(tmp) as z:
            if z.testzip() is not None:
                raise SafetyError('ZIP не прошёл самопроверку.')
        os.replace(tmp, dst)
        return dst
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
