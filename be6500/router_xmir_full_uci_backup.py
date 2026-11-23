"""Stage 9L: read-only, *private local* copy of two exact UCI config files.

User must supply the already verified stage-9G private ZIP. Its whole-file
hashes pin the ONLY acceptable configuration contents. No arbitrary filenames,
router writes, UCI commits, services, reboots, or restores are implemented.

The resulting ZIP IS SENSITIVE: the raw LuCI/firewall configuration can contain
credentials and the persistent SSH hook. It must never be uploaded or logged.
A verified copy does NOT imply an executable or power-loss-safe rollback.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

from .core import SafetyError
from .router_xmir_uci import inspect_uci, UciAudit
from .router_xmir_uci_backup import _gate
from .router_xmir_offline_rehearsal import (
    _open_checked_zip, _verify_9g, MAX_9G, PINNED_ZIP_9G_SHA256,
)

PROTOCOL = 'XMIR_FULL_UCI_9L'
SCOPE = (('luci', '/etc/config/luci'), ('firewall', '/etc/config/firewall'))
MAX_FILE = 256 * 1024
MAX_TOTAL = 512 * 1024
MAX_WIRE = ((MAX_FILE + 2) // 3) * 4 + 8192
H = re.compile(r'[a-f0-9]{64}\Z')
B64 = re.compile(r'[A-Za-z0-9+/=\r\n]*\Z')
NUM = re.compile(r'(?:0|[1-9][0-9]{0,9})\Z')
MODE = re.compile(r'[0-7]{3,4}\Z')


def load_verified_9g_hashes(path: str | Path) -> tuple[tuple[str, str], ...]:
    """Validate the *exact owner's* 9G ZIP, return only its two digests."""
    p = Path(path)
    try:
        z, raw = _open_checked_zip(p, MAX_9G, {'uci_language_fields.json'})
        try:
            if hashlib.sha256(raw).hexdigest() != PINNED_ZIP_9G_SHA256:
                raise SafetyError('Этап 9L: выбранный ZIP 9G не совпадает с подтверждённой копией.')
            _verify_9g(z)
            obj = json.loads(z.read('uci_language_fields.json').decode('utf-8'))
            hashes = obj['uci_config_sha256']
            result = tuple((key, hashes[key]) for key, _ in SCOPE)
            if not all(H.fullmatch(v) for _, v in result):
                raise SafetyError('Этап 9L: в 9G неверные контрольные суммы.')
            return result
        finally:
            z.close()
    except SafetyError:
        raise
    except Exception:
        raise SafetyError('Этап 9L: чтение приватного снимка 9G не удалось.') from None


def build_command(key: str, expected_hash: str) -> str:
    """Fixed, bounded, metadata + base64 protocol. No user-derived shell paths."""
    if key not in dict(SCOPE) or not isinstance(expected_hash, str) or not H.fullmatch(expected_hash):
        raise SafetyError('Этап 9L: неизвестная конфигурация или SHA-256.')
    path = dict(SCOPE)[key]
    lines = [
        'command -v sha256sum >/dev/null 2>&1 || exit 10',
        'command -v stat >/dev/null 2>&1 || exit 11',
        'command -v base64 >/dev/null 2>&1 || exit 12',
        'command -v uci >/dev/null 2>&1 || exit 13',
        '[ "$(id -u)" = 0 ] || exit 14',
        '[ ! -L /etc ] && [ ! -L /etc/config ] || exit 15',
        f'[ ! -L {path} ] && [ -f {path} ] && [ -r {path} ] || exit 16',
        f'n=$(stat -c %s {path} 2>/dev/null) || exit 17',
        f'case "$n" in ""|*[!0-9]*) exit 18;; esac; [ "$n" -gt 0 ] && [ "$n" -le {MAX_FILE} ] || exit 19',
        'unchanged() {',
        '  x=$(uci -q changes luci 2>/dev/null) || exit 20; [ -z "$x" ] || exit 21',
        '  x=$(uci -q changes firewall 2>/dev/null) || exit 22; [ -z "$x" ] || exit 23',
        '}',
        'unchanged',
        f'h=$(sha256sum {path} 2>/dev/null) || exit 24; h=${{h%% *}}',
        f'[ "$h" = "{expected_hash}" ] || exit 25',
        f"printf 'BEGIN|{PROTOCOL}|{key}|{expected_hash}\\n'",
        f"stat -c 'META|%s|%a|%u|%g' {path} || exit 26",
        "printf 'PAYLOAD\\n'",
        f'base64 {path} || exit 27',
        'unchanged',
        f'h=$(sha256sum {path} 2>/dev/null) || exit 28; h=${{h%% *}}',
        f'[ "$h" = "{expected_hash}" ] || exit 29',
        f'[ "$(stat -c %s {path} 2>/dev/null)" = "$n" ] || exit 30',
        f"printf '\\nEND|{PROTOCOL}|{key}\\n'",
    ]
    cmd = '\n'.join(lines)
    if len(cmd.encode('ascii')) >= 3000:
        raise RuntimeError('Stage 9L SSH command size exceeded')
    return cmd


def parse_file(key: str, expected_hash: str, out: str) -> tuple[bytes, tuple[str, int, int]]:
    if key not in dict(SCOPE) or not isinstance(expected_hash, str) or not H.fullmatch(expected_hash):
        raise SafetyError('Этап 9L: неверный запрос к файлу.')
    if not isinstance(out, str) or len(out) > MAX_WIRE or '\x00' in out or '\ufffd' in out:
        raise SafetyError('Этап 9L: некорректная длина ответа SSH.')
    prefix = f'BEGIN|{PROTOCOL}|{key}|{expected_hash}\nMETA|'
    if not out.startswith(prefix):
        raise SafetyError('Этап 9L: неверный заголовок передачи.')
    parts = out[len(prefix):].partition('\nPAYLOAD\n')
    if not parts[1]:
        raise SafetyError('Этап 9L: метаданные файла отсутствуют.')
    attrs = parts[0].split('|')
    if (len(attrs) != 4 or not NUM.fullmatch(attrs[0]) or not MODE.fullmatch(attrs[1])
            or not NUM.fullmatch(attrs[2]) or not NUM.fullmatch(attrs[3])):
        raise SafetyError('Этап 9L: некорректные метаданные файла.')
    size, mode, uid, gid = int(attrs[0]), attrs[1], int(attrs[2]), int(attrs[3])
    if not 0 < size <= MAX_FILE or uid >= 2**32 or gid >= 2**32:
        raise SafetyError('Этап 9L: файл слишком велик или неверный владелец.')
    trailer = f'\nEND|{PROTOCOL}|{key}\n'
    if not parts[2].endswith(trailer):
        raise SafetyError('Этап 9L: SSH-передача неполная.')
    encoded = parts[2][:-len(trailer)]
    if not B64.fullmatch(encoded) or len(encoded) > MAX_WIRE:
        raise SafetyError('Этап 9L: недопустимая кодировка данных.')
    try:
        raw = base64.b64decode(encoded.replace('\n', '').replace('\r', ''), validate=True)
    except (ValueError, binascii.Error):
        raise SafetyError('Этап 9L: повреждены переданные данные.') from None
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != expected_hash:
        raise SafetyError('Этап 9L: содержимое не совпадает с копией 9G.')
    return raw, (mode, uid, gid)


@dataclass(frozen=True)
class FullUciBackup:
    entries: tuple[tuple[str, bytes, tuple[str, int, int]], ...]
    hashes: tuple[tuple[str, str], ...]


def collect_verified_full_uci(session, hashes: tuple[tuple[str, str], ...], verified_web=None) -> FullUciBackup:
    if tuple(k for k, _ in hashes) != tuple(k for k, _ in SCOPE) or not all(H.fullmatch(h) for _, h in hashes):
        raise SafetyError('Этап 9L: ожидаемые контрольные суммы 9G неполны.')
    before = inspect_uci(session, verified_web=verified_web)
    _gate(before)
    entries = []
    for key, digest in hashes:
        try:
            rc, out, err = session.run(build_command(key, digest), timeout=60, limit=MAX_WIRE)
        except Exception:
            raise SafetyError('Этап 9L: SSH-чтение прервано; приватная копия не создана.') from None
        if rc != 0 or err.strip():
            raise SafetyError('Этап 9L: состояние UCI или файла отличается от 9G; копия не создана.')
        raw, attrs = parse_file(key, digest, out)
        entries.append((key, raw, attrs))
    after = inspect_uci(session, verified_web=verified_web)
    _gate(after)
    if before != after:
        raise SafetyError('Этап 9L: XMiR или SSH изменился во время чтения; данные отброшены.')
    return FullUciBackup(tuple(entries), hashes)


def _make_zip(data: FullUciBackup) -> bytes:
    if not isinstance(data, FullUciBackup) or len(data.entries) != len(SCOPE):
        raise SafetyError('Этап 9L: отсутствуют данные двух конфигураций.')
    entries = {}
    records = []
    if tuple(k for k, _ in data.hashes) != tuple(k for k, _ in SCOPE):
        raise SafetyError('Этап 9L: неправильные контрольные суммы.')
    for (key, path), (gotkey, raw, (mode, uid, gid)), (hashkey, digest) in zip(SCOPE, data.entries, data.hashes):
        if (key != gotkey or key != hashkey or not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_FILE
                or not H.fullmatch(digest) or hashlib.sha256(raw).hexdigest() != digest
                or not MODE.fullmatch(mode) or not (0 <= uid < 2**32 and 0 <= gid < 2**32)):
            raise SafetyError('Этап 9L: данные копии или атрибуты неверны.')
        name = 'configs/' + key + '.bin'
        entries[name] = raw
        records.append({'key': key, 'source': path, 'archive_name': name, 'size': len(raw),
                        'sha256': digest, 'mode': mode, 'uid': uid, 'gid': gid})
    if sum(map(len, entries.values())) > MAX_TOTAL:
        raise SafetyError('Этап 9L: объём конфигураций вне лимита.')
    manifest = {
        'protocol': PROTOCOL, 'model': 'RN02', 'firmware': '1.0.64',
        'scope': 'EXACT_FULL_FILES_ETC_CONFIG_LUCI_AND_FIREWALL',
        'router_write': 'NONE', 'cleanup_authorized': 'NO', 'rollback_ready': 'NO',
        'warning': 'SENSITIVE, UNENCRYPTED: includes every option and possibly passwords/SSH hook. Never share.',
        'restoration': 'NOT IMPLEMENTED; NEVER replace whole firewall config automatically.',
        'source_9g_sha256': PINNED_ZIP_9G_SHA256,
        'files': records,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(entries):
            z.writestr(name, entries[name])
        z.writestr('manifest.json', json.dumps(manifest, indent=2, ensure_ascii=False) + '\n')
    payload = buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        if z.testzip() is not None or set(z.namelist()) != set(entries) | {'manifest.json'}:
            raise SafetyError('Этап 9L: ZIP не прошёл контроль целостности.')
        for name, raw in entries.items():
            if z.read(name) != raw:
                raise SafetyError('Этап 9L: ZIP не соответствует полученным файлам.')
    return payload


@dataclass(frozen=True)
class FullUciReceipt:
    size: int
    sha256: str
    def text(self, lang: str = 'ru') -> str:
        if lang == 'en':
            return (f'Stage 9L — private full LuCI/firewall config snapshot (2 files).\nprotocol={PROTOCOL}\n'
                    'router_write=NONE\nfiles_verified=2\nconfig_values_exported=PRIVATE_PC_ZIP_ONLY\n'
                    f'zip_size={self.size}\nzip_sha256={self.sha256}\n'
                    'cleanup_authorized=NO\nrollback_ready=NO\n'
                    'SENSITIVE, UNENCRYPTED. Do not share the ZIP; full config restoration is NOT implemented.\n')
        return (f'Этап 9L — две полные конфигурации LuCI/firewall сохранены на ПК.\nprotocol={PROTOCOL}\n'
                'router_write=NONE\nfiles_verified=2\nconfig_values_exported=PRIVATE_PC_ZIP_ONLY\n'
                f'zip_size={self.size}\nzip_sha256={self.sha256}\n'
                'cleanup_authorized=NO\nrollback_ready=NO\n'
                'ZIP содержит конфиденциальные настройки и НЕ зашифрован. Не присылайте его. '
                'Аварийный откат ещё не разработан.\n')


def save_private_full_uci(data: FullUciBackup, destination: str | Path) -> FullUciReceipt:
    dest = Path(destination)
    if (dest.suffix.lower() != '.zip' or not dest.parent.is_dir() or dest.is_symlink() or dest.exists()):
        raise SafetyError('Этап 9L: выберите новое имя ZIP в существующей личной папке.')
    payload = _make_zip(data)
    fd, tmp = tempfile.mkstemp(prefix='.be6500-9l-', suffix='.tmp', dir=dest.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            if os.name == 'posix':
                os.fchmod(f.fileno(), 0o600)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, dest)  # never overwrite an existing backup
        with dest.open('rb') as f:
            check = f.read(len(payload) + 1)
        if check != payload:
            try:
                dest.unlink()
            finally:
                raise SafetyError('Этап 9L: проверка сохранённого ZIP не удалась.')
        return FullUciReceipt(len(payload), hashlib.sha256(payload).hexdigest())
    except FileExistsError:
        raise SafetyError('Этап 9L: выбранный ZIP уже существует.') from None
    except OSError:
        raise SafetyError('Этап 9L: сохранение ZIP на ПК не удалось.') from None
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
