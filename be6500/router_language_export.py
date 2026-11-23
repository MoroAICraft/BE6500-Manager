"""Read-only, bounded export of two *known* old LuCI RU/EN catalogs.

No script/config export. No writes to router, no chmod, no remounts, no changes
of SSH/root, network, firmware, autostart or Chinese localization. Local ZIP
is generated only after the caller chooses a PC destination.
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
from .router_language_trace import inspect_language_trace, LANG_FILES

PROTOCOL = 'LANG_EXPORT_3'
MAX_CATALOG = 512 * 1024
SPECS = {
    'ru': ('/etc/crontabs/patches/base.ru.lmo', '/usr/lib/lua/luci/i18n/base.ru.lmo', 'base.ru.lmo'),
    'en': ('/etc/crontabs/patches/base.en.lmo', '/usr/lib/lua/luci/i18n/base.en.lmo', 'base.en.lmo'),
}
_BASE64 = re.compile(r'[A-Za-z0-9+/=\r\n]*\Z')


def _expected_size(trace, language: str) -> int:
    d = dict(trace.items)
    if language not in SPECS:
        raise SafetyError('Неизвестный языковой пакет.')
    k = 'ru' if language == 'ru' else 'en'
    try:
        stage = int(d['stage_' + k]); active = int(d['active_' + k])
    except (ValueError, KeyError, TypeError):
        raise SafetyError('Размер языкового файла не подтверждён.') from None
    if stage != active or not 1024 <= stage <= MAX_CATALOG:
        raise SafetyError('Размеры RU/EN не совпадают или выходят за пределы безопасного экспорта.')
    if d.get(k + '_stage_active') != 'same':
        raise SafetyError('Активный языковой пакет отличается от подготовленного.')
    return stage


def _check_trace(trace):
    items = dict(trace.items)
    flags = dict(trace.inventory.flags)
    required = ('script_bind_mount','script_language_glob','script_register_ru',
                'script_register_en','luci_mirror_identity','xiaoqiang_mirror_identity')
    if any(items.get(k) != 'yes' for k in required):
        raise SafetyError('Старый языковой механизм отличается от исследованного; экспорт остановлен.')
    for k in ('firewall_lang','firewall_lang_enabled','mount_luci','mount_xq','firewall_ssh_ours'):
        if flags.get(k) != 'yes':
            raise SafetyError('Повторная проверка языкового механизма / SSH не пройдена.')
    if flags.get('firewall_lang_path') != 'expected':
        raise SafetyError('Неизвестный путь языкового автозапуска.')
    return {k: _expected_size(trace, k) for k in ('ru','en')}


def build_command(lang: str, expected: int) -> str:
    """Fixed allowlisted file paths; expected is a bounded integer, never a path."""
    if lang not in SPECS or type(expected) is not int or not 1024 <= expected <= MAX_CATALOG:
        raise SafetyError('Некорректный запрос экспорта языков.')
    stage, active, _ = SPECS[lang]
    # No user-controlled strings are placed into the remote shell.
    return '\n'.join([
        'command -v base64 >/dev/null 2>&1 || exit 11',
        'command -v stat >/dev/null 2>&1 || exit 12',
        'command -v cmp >/dev/null 2>&1 || exit 13',
        f"[ ! -L '{stage}' ] && [ -f '{stage}' ] && [ -r '{stage}' ] || exit 14",
        f"[ ! -L '{active}' ] && [ -f '{active}' ] || exit 15",
        f"[ \"$(stat -c %s '{stage}' 2>/dev/null)\" = '{expected}' ] || exit 16",
        f"[ \"$(stat -c %s '{active}' 2>/dev/null)\" = '{expected}' ] || exit 17",
        f"cmp -s '{stage}' '{active}' || exit 18",
        f"printf 'BEGIN|{PROTOCOL}|{lang}|{expected}\\n'",
        f"base64 '{stage}' || exit 19",
        f"printf '\\nEND|{PROTOCOL}|{lang}\\n'",
    ])


def parse_catalog(lang: str, expected: int, output: str) -> bytes:
    if lang not in SPECS or type(expected) is not int or not 1024 <= expected <= MAX_CATALOG:
        raise SafetyError('Некорректные параметры языкового экспорта.')
    maxlen = ((expected + 2)//3)*4 + expected//40 + 1024
    if not isinstance(output,str) or len(output)>maxlen or '\x00' in output or '\ufffd' in output:
        raise SafetyError('Неправильный объём или формат языкового архива.')
    start = f'BEGIN|{PROTOCOL}|{lang}|{expected}\n'
    end = f'\nEND|{PROTOCOL}|{lang}\n'
    if not output.startswith(start) or not output.endswith(end):
        raise SafetyError('Неверные границы ответа при копировании языков.')
    encoded = output[len(start):-len(end)]
    if not _BASE64.fullmatch(encoded):
        raise SafetyError('Получены недопустимые символы в языковом пакете.')
    encoded = encoded.replace('\n','').replace('\r','')
    try:
        raw = base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):
        raise SafetyError('Языковой пакет повреждён при передаче.') from None
    if len(raw) != expected:
        raise SafetyError('Неправильная длина загруженного языкового файла.')
    return raw


@dataclass(frozen=True)
class LanguageBundle:
    ru: bytes
    en: bytes
    hashes: tuple[tuple[str,str], ...]

    def summary(self, lang='ru'):
        if lang == 'en':
            return ('Two old language catalogs were copied to PC only; router unchanged. '
                    'The ZIP includes catalogs and a non-sensitive checksum manifest.')
        return ('Два старых языковых пакета скопированы только на ПК. '
                'Роутер не изменён; ZIP содержит каталоги и контрольные суммы.')


def collect_language_bundle(session, verified_web=None) -> LanguageBundle:
    """Two bounded reads after stage-2 preflight, then recheck no file drift."""
    first = inspect_language_trace(session, verified_web=verified_web)
    sizes = _check_trace(first)
    data = {}
    for lang in ('ru','en'):
        expected = sizes[lang]
        cmd = build_command(lang, expected)
        # base64 output is ASCII; a bounded SSHSession.run text API suffices.
        limit = ((expected+2)//3)*4 + expected//40 + 1024
        rc, output, err = session.run(cmd, timeout=45, limit=limit)
        if rc != 0 or err.strip():
            raise SafetyError('Не удалось безопасно прочитать языковой пакет; файлов на роутере не меняли.')
        data[lang] = parse_catalog(lang, expected, output)
    second = inspect_language_trace(session, verified_web=verified_web)
    if second != first or _check_trace(second) != sizes:
        raise SafetyError('Состояние языковых файлов изменилось во время чтения; результат отброшен.')
    hashes = tuple((lang,hashlib.sha256(data[lang]).hexdigest()) for lang in ('ru','en'))
    return LanguageBundle(data['ru'],data['en'],hashes)


def save_bundle(bundle: LanguageBundle, path: str | Path) -> Path:
    """Only a local atomic ZIP. No remote side effects."""
    path = Path(path)
    if path.suffix.lower() != '.zip' or not path.parent.is_dir():
        raise SafetyError('Укажите существующую папку и имя ZIP-архива.')
    if not isinstance(bundle, LanguageBundle):
        raise SafetyError('Неверный формат пакета экспорта.')
    data = {'ru':bundle.ru, 'en':bundle.en}
    if any(not isinstance(value,bytes) or not 1024 <= len(value) <= MAX_CATALOG for value in data.values()):
        raise SafetyError('Неожиданное содержимое языкового пакета.')
    for lang, expectedhash in bundle.hashes:
        if lang not in data or hashlib.sha256(data[lang]).hexdigest() != expectedhash:
            raise SafetyError('Контрольная сумма языкового пакета не совпала.')
    manifest = {
        'purpose':'offline inspection of old RU/EN localization',
        'target':'Xiaomi BE6500 RN02 / MiWiFi 1.0.64',
        'protocol':PROTOCOL, 'router_write':'NONE',
        'note':'Contains only two old LuCI language catalog files; no scripts, router settings, keys or SN.',
        'files':{SPECS[k][2]:{'size':len(v),'sha256':hashlib.sha256(v).hexdigest()}
                 for k,v in data.items()},
    }
    fd, tmp = tempfile.mkstemp(prefix='.be6500-lang-', suffix='.tmp', dir=path.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for k,v in data.items():
                z.writestr(SPECS[k][2], v)
            z.writestr('manifest.json',json.dumps(manifest,ensure_ascii=False,indent=2)+'\n')
        with zipfile.ZipFile(tmp) as z:
            if z.testzip() is not None:
                raise SafetyError('Ошибка проверки ZIP-архива языков.')
        os.replace(tmp, path)
        return path
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass
