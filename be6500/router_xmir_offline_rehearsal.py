"""Stage 9H: strictly local verification of private 9E+9G XMiR backups.

This module has no transport, SSH, filesystem writes or router mutation.
It never returns file contents, UCI values or paths in the user report.
It is NOT an emergency restore test or authorization for uninstall.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

from .core import SafetyError
from .router_xmir_backup import PINNED, AUDIT_MAP
from .router_xmir_uci_backup import EXACT_KEYS, ABSENT_KEYS

PROTOCOL = 'XMIR_OFFLINE_GATES_9H'
H = re.compile(r'[0-9a-f]{64}\Z')
MAX_9E = 1024 * 1024
MAX_9G = 64 * 1024
MAX_JSON_9E = 16 * 1024
MAX_JSON_9G = 8 * 1024
MAX_ENTRY = 512 * 1024
STOCK_SYSINFO_SHA256 = 'f3753920f7366c04f8ff1daf2c64d1b4b7e26330087714728bf3f351ca673722'
# Exact private ZIP digests from owner's verified 9E / 9G receipts.
PINNED_ZIP_9E_SHA256 = '018897164d6c549e37da1c9887e578f1c3a0d196d3f60dce9a61bc652e6276ab'
PINNED_ZIP_9G_SHA256 = '08d4112c301829a9aa9f61f280abf2a3c2901c5b55ef28f9a8598bf058b5ca2b'


def _reject(reason: str) -> None:
    # No source file bytes, values or user local paths in error messages.
    raise SafetyError('Этап 9H: '+reason+' Архивы не изменены.')


def _open_checked_zip(path: Path, size_cap: int, expected: set[str]) -> tuple[zipfile.ZipFile, bytes]:
    if not path.is_file() or path.is_symlink():
        _reject('выберите обычный локальный ZIP-файл.')
    size = path.stat().st_size
    if size < 64 or size > size_cap:
        _reject('размер ZIP вне разрешённых пределов.')
    try:
        raw=path.read_bytes()
        if len(raw)!=size:
            _reject('файл изменился во время чтения.')
        # Never expose the path in errors from the ZIP library.
        from io import BytesIO
        z=zipfile.ZipFile(BytesIO(raw))
        members=z.infolist()
        names=[m.filename for m in members]
        if len(names)!=len(expected) or set(names)!=expected or len(set(names))!=len(names):
            _reject('в ZIP отсутствуют обязательные записи или имеются посторонние.')
        for m in members:
            mode=(m.external_attr >> 16) & 0xffff
            if m.is_dir() or stat.S_ISLNK(mode) or m.file_size>MAX_ENTRY or m.file_size<1 or m.flag_bits & 0x1:
                _reject('в ZIP найден неподходящий тип записи.')
            if m.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                _reject('неподдерживаемый тип сжатия.')
        if z.testzip() is not None:
            _reject('контроль целостности ZIP не пройден.')
        return z,raw
    except SafetyError:
        raise
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,OverflowError):
        _reject('не удалось проверить ZIP или файл повреждён.')


def _json_exact(z:zipfile.ZipFile, name:str, cap:int)->dict:
    if z.getinfo(name).file_size>cap:
        _reject('слишком большой служебный манифест.')
    try:
        obj=json.loads(z.read(name).decode('utf-8'))
    except (ValueError,UnicodeError,RuntimeError,zipfile.BadZipFile):
        _reject('манифест имеет неверный формат.')
    if type(obj) is not dict:
        _reject('манифест не является объектом.')
    return obj


def _verify_9e(z:zipfile.ZipFile) -> None:
    d=_json_exact(z,'manifest.json',MAX_JSON_9E)
    for key,value in {'protocol':'XMIR_BACKUP_9E','device':'Xiaomi BE6500 RN02',
        'firmware':'MiWiFi 1.0.64','router_write':'NONE',
        'cleanup_authorized':'NO','rollback_ready':'NO'}.items():
        if d.get(key)!=value:
            _reject('манифест 9E не соответствует проверенному этапу.')
    files=d.get('files')
    if type(files) is not dict or set(files)!={k for k,_,_ in PINNED}:
        _reject('манифест 9E не содержит ровно шесть заданных файлов.')
    for key,size,digest in PINNED:
        m=files[key]
        if type(m) is not dict or set(m)!={'archive_name','source_path','size','sha256','mode','uid','gid'}:
            _reject('метаданные файла 9E отличаются от обязательных.')
        name='files/'+key+'.bin'
        if m.get('archive_name')!=name or m.get('source_path')!=AUDIT_MAP[key] or type(m.get('size')) is not int or m['size']!=size or m.get('sha256')!=digest:
            _reject('атрибуты архивной записи 9E изменены.')
        if not isinstance(m.get('mode'),str) or re.fullmatch(r'[0-7]{3,4}',m['mode']) is None:
            _reject('некорректные права архивного файла.')
        if any(type(m.get(a)) is not int or not 0<=m[a]<2**32 for a in ('uid','gid')):
            _reject('неверные атрибуты владельца.')
        info=z.getinfo(name)
        if info.file_size!=size:
            _reject('размер архивного файла 9E изменился.')
        if hashlib.sha256(z.read(name)).hexdigest()!=digest:
            _reject('SHA-256 файла 9E не совпадает с эталоном.')


def _verify_9g(z:zipfile.ZipFile) -> None:
    d=_json_exact(z,'uci_language_fields.json',MAX_JSON_9G)
    for key,value in {'protocol':'XMIR_UCI_TARGET_SNAPSHOT_9G','model':'RN02',
        'firmware':'MiWiFi 1.0.64','scope':'ONLY_EXACT_LEGACY_LANGUAGE_UCI_FIELDS',
        'router_write':'NONE','uci_snapshot_complete':'NO',
        'cleanup_authorized':'NO','rollback_ready':'NO'}.items():
        if d.get(key)!=value:
            _reject('манифест 9G не соответствует проверенному этапу.')
    hashes=d.get('uci_config_sha256')
    if type(hashes) is not dict or set(hashes)!={'luci','firewall'} or not all(isinstance(v,str) and H.fullmatch(v) for v in hashes.values()):
        _reject('хеши конфигурации в 9G неполны.')
    fields=d.get('verified_fields')
    if type(fields) is not list or len(fields)!=len(EXACT_KEYS)+len(ABSENT_KEYS):
        _reject('список языковых ключей 9G неполон.')
    for field,(key,uci_path,value) in zip(fields,EXACT_KEYS):
        if type(field) is not dict or field!={'id':key,'uci_path':uci_path,'presence':'present','exact_value':value}:
            _reject('в 9G обнаружено отличающееся значение языкового ключа.')
    for field,(key,uci_path) in zip(fields[len(EXACT_KEYS):],ABSENT_KEYS):
        if type(field) is not dict or field!={'id':key,'uci_path':uci_path,'presence':'absent','exact_value':None}:
            _reject('в 9G обнаружен неожиданный дополнительный ключ.')


@dataclass(frozen=True)
class OfflineGateResult:
    files_count:int=6
    uci_field_count:int=9
    def text(self,lang='ru')->str:
        if lang=='en':
            return (f'Stage 9H — OFFLINE backup verification, NO router contact.\nprotocol={PROTOCOL}\n'
             'backup_9e_verified=YES\nbackup_9g_verified=YES\nstock_sysinfo_reference_known=YES\n'
             'private_data_exported=NO\nrouter_contact=NO\nrouter_write=NONE\n'
             'full_uci_snapshot=NO\nemergency_recovery_rehearsed=NO\n'
             'live_underlay_verified=NO\nfirmware_authenticity_verified=NO\n'
             'cleanup_authorized=NO\nrollback_ready=NO\n'
             'The two private archives match the original scoped records. This is not a restore test.\n'
             'NEXT: design/test crash-safe rollback and confirm live factory underlay, without touching SSH.\n')
        return (f'Этап 9H — проверка архивов на ПК, без подключения к роутеру.\nprotocol={PROTOCOL}\n'
         'backup_9e_verified=YES\nbackup_9g_verified=YES\nstock_sysinfo_reference_known=YES\n'
         'private_data_exported=NO\nrouter_contact=NO\nrouter_write=NONE\n'
         'full_uci_snapshot=NO\nemergency_recovery_rehearsed=NO\n'
         'live_underlay_verified=NO\nfirmware_authenticity_verified=NO\n'
         'cleanup_authorized=NO\nrollback_ready=NO\n'
         'Оба частных архива соответствуют проверенным данным 9E/9G. Это НЕ испытание восстановления.\n'
         'ДАЛЬШЕ: испытать защищённый откат и проверить заводскую основу на роутере, не затрагивая SSH.\n')


def verify_offline_backups(files_9e: str|Path,uci_9g: str|Path)->OfflineGateResult:
    """No network, no file writes, no archive extraction to disk."""
    try:
        one=Path(files_9e)
        two=Path(uci_9g)
        if one.resolve(strict=True)==two.resolve(strict=True):
            _reject('для 9E и 9G выбрана одна и та же копия.')
        z1,raw1=_open_checked_zip(one,MAX_9E,{'manifest.json'}|{'files/'+k+'.bin' for k,_,_ in PINNED})
        if hashlib.sha256(raw1).hexdigest()!=PINNED_ZIP_9E_SHA256:
            _reject('ZIP 9E не совпадает с подтверждённой квитанцией.')
        try:_verify_9e(z1)
        finally:z1.close()
        z2,raw2=_open_checked_zip(two,MAX_9G,{'uci_language_fields.json'})
        if hashlib.sha256(raw2).hexdigest()!=PINNED_ZIP_9G_SHA256:
            _reject('ZIP 9G не совпадает с подтверждённой квитанцией.')
        try:_verify_9g(z2)
        finally:z2.close()
        # No state transition can be inferred from two *partial* snapshots.
        return OfflineGateResult()
    except SafetyError:
        raise
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile):
        _reject('локальная проверка не завершилась.')
