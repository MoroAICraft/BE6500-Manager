"""Stage 9G: private local snapshot of EXACT ALLOWLISTED XMiR UCI fields.

Nothing on the router is modified. The remote command transmits only constant
MATCH markers and hashes of two configuration files, not their contents nor
arbitrary UCI option values. The fixed expected values were independently
observed from stage 9F and the user's old language-only patch script.

Not a complete UCI/firewall backup. Not a tested rollback. No cleanup allowed.
Never export the unscoped firewall config, SSH sections or private values.
"""
from __future__ import annotations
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

PROTOCOL = 'XMIR_UCI_TARGET_SNAPSHOT_9G'
MAX_WIRE = 1500
# Each value is a deliberate constant, validated ON THE ROUTER before emitting
# a simple MATCH marker. No arbitrary UCI bytes are exported via SSH.
EXACT_KEYS = (
    ('luci_languages_section', 'luci.languages', 'internal'),
    ('luci_ru', 'luci.languages.ru', 'Русский'),
    ('luci_en', 'luci.languages.en', 'English'),
    ('luci_main_lang', 'luci.main.lang', 'zh_cn'),
    ('firewall_lang_section', 'firewall.auto_lang_patch', 'include'),
    ('firewall_lang_path', 'firewall.auto_lang_patch.path', '/etc/crontabs/patches/lang_patch.sh'),
    ('firewall_lang_enabled', 'firewall.auto_lang_patch.enabled', '1'),
    ('firewall_lang_type', 'firewall.auto_lang_patch.type', 'script'),
)
ABSENT_KEYS = (('firewall_lang_reload','firewall.auto_lang_patch.reload'),)
PKG_FILES = (('luci','/etc/config/luci'), ('firewall','/etc/config/firewall'))
H = re.compile(r'[0-9a-f]{64}\Z')
assert len({k for k,_,_ in EXACT_KEYS}) == len(EXACT_KEYS)


def build_command() -> str:
    """Conservative shell: fixed keys, no values/unknown options in stdout."""
    lines = [
        'command -v uci >/dev/null 2>&1 || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        '[ "$(id -u)" = "0" ] || exit 13',
        '[ -f /etc/config/luci ] && [ -f /etc/config/firewall ] || exit 14',
        '[ ! -L /etc/config/luci ] && [ ! -L /etc/config/firewall ] || exit 15',
        'unchanged() {',
        ' pending=$(uci -q changes luci 2>/dev/null) || exit 16',
        ' [ -z "$pending" ] || exit 16',
        ' pending=$(uci -q changes firewall 2>/dev/null) || exit 17',
        ' [ -z "$pending" ] || exit 17',
        '}',
        'dig() {',
        ' t=$(sha256sum "$1" 2>/dev/null) || exit 18',
        ' t=${t%% *}',
        ' case "$t" in *[!0-9a-f]*|"") exit 19;; esac',
        ' [ "${#t}" = 64 ] || exit 20',
        ' printf "%s" "$t"',
        '}',
        'unchanged',
        'h1=$(dig /etc/config/luci) || exit 21',
        'h2=$(dig /etc/config/firewall) || exit 22',
    ]
    for _, key, val in EXACT_KEYS:
        # Use ASCII shell-safe quoted string; Russian label represented with UTF8.
        if "'" in key+val or '\n' in key+val:
            raise RuntimeError('invalid pinned UCI literal')
        lines += [f"v=$(uci -q get '{key}' 2>/dev/null) || exit 23",
                  f"[ \"$v\" = '{val}' ] || exit 24"]
    for _,key in ABSENT_KEYS:
        lines += [f"if uci -q get '{key}' >/dev/null 2>&1; then exit 25; fi"]
    lines += [
        'unchanged',
        '[ "$(dig /etc/config/luci)" = "$h1" ] || exit 26',
        '[ "$(dig /etc/config/firewall)" = "$h2" ] || exit 27',
        f"printf 'BEGIN|{PROTOCOL}\\n'",
        "printf 'HASH|luci|%s\\n' \"$h1\"",
        "printf 'HASH|firewall|%s\\n' \"$h2\"",
    ]
    for key,_,_ in EXACT_KEYS:
        lines.append(f"printf 'KEY|{key}|match\\n'")
    for key,_ in ABSENT_KEYS:
        lines.append(f"printf 'KEY|{key}|absent\\n'")
    lines.append(f"printf 'END|{PROTOCOL}\\n'")
    out='\n'.join(lines)
    if len(out.encode('utf-8')) > 4800:
        raise RuntimeError('9G SSH command budget exceeded')
    return out


@dataclass(frozen=True)
class VerifiedUciFields:
    hashes: tuple[tuple[str,str], ...]
    fields: tuple[tuple[str,str|None], ...]
    before: UciAudit


def _gate(report: UciAudit) -> None:
    if not isinstance(report, UciAudit):
        raise SafetyError('Этап 9G: проверка UCI 9F отсутствует.')
    v=dict(report.fields)
    expected={'luci_languages_section':'internal','luci_ru':'present','luci_en':'present',
              'luci_main_lang':'zh_cn','firewall_lang_section':'include',
              'firewall_lang_path':'expected','firewall_lang_enabled':'yes',
              'firewall_lang_type':'script','firewall_lang_reload':'absent',
              'firewall_lang_options':'known_only', 'pending_luci':'clean',
              'pending_firewall':'clean','ssh_hook_present':'yes'}
    # Do NOT require luci_language_options known_only: factory Chinese options
    # may exist; they will not be read into snapshot or changed in any way.
    if not all(v.get(k)==x for k,x in expected.items()) or v.get('luci_language_options') not in ('known_only','extra'):
        raise SafetyError('Этап 9G: языковые UCI-параметры изменились; резервирование остановлено.')


def parse_reply(raw: str, before: UciAudit) -> VerifiedUciFields:
    _gate(before)
    if not isinstance(raw,str) or len(raw)>MAX_WIRE or '\x00' in raw or '\ufffd' in raw:
        raise SafetyError('Этап 9G: недопустимый размер или содержимое ответа.')
    rows=raw.splitlines()
    expected_rows=2+len(PKG_FILES)+len(EXACT_KEYS)+len(ABSENT_KEYS)
    if (len(rows)!=expected_rows or rows[0]!=f'BEGIN|{PROTOCOL}'
            or rows[-1]!=f'END|{PROTOCOL}'):
        raise SafetyError('Этап 9G: неполный или неожиданный формат ответа.')
    hashes=[]
    offset=1
    for pkg,_ in PKG_FILES:
        parts=rows[offset].split('|');offset+=1
        if len(parts)!=3 or parts[:2]!=['HASH',pkg] or not H.fullmatch(parts[2]):
            raise SafetyError('Этап 9G: контрольная сумма UCI отклонена.')
        hashes.append((pkg,parts[2]))
    for key,_,_ in EXACT_KEYS:
        if rows[offset]!=f'KEY|{key}|match':
            raise SafetyError('Этап 9G: обязательное значение не совпадает.')
        offset+=1
    for key,_ in ABSENT_KEYS:
        if rows[offset]!=f'KEY|{key}|absent':
            raise SafetyError('Этап 9G: необязательный параметр отличается.')
        offset+=1
    return VerifiedUciFields(tuple(hashes),
        tuple((k,v) for k,_,v in EXACT_KEYS)+tuple((k,None) for k,_ in ABSENT_KEYS), before)


def collect_verified_uci_fields(session, verified_web=None) -> VerifiedUciFields:
    before=inspect_uci(session,verified_web=verified_web)
    _gate(before)
    try:
        rc,raw,err=session.run(build_command(),timeout=40,limit=MAX_WIRE)
    except Exception:
        raise SafetyError('Этап 9G: SSH-просмотр не завершён; файл не создан.') from None
    if rc!=0 or err.strip():
        raise SafetyError('Этап 9G: неизвестное состояние UCI или ошибка чтения; файл не создан.')
    data=parse_reply(raw,before)
    after=inspect_uci(session,verified_web=verified_web)
    _gate(after)
    if before != after:
        raise SafetyError('Этап 9G: состояние UCI/XMiR изменилось во время чтения.')
    return data


def _archive_bytes(data:VerifiedUciFields) -> bytes:
    if not isinstance(data,VerifiedUciFields):
        raise SafetyError('Этап 9G: не получены проверенные данные.')
    _gate(data.before)
    expected=tuple((k,v) for k,_,v in EXACT_KEYS)+tuple((k,None) for k,_ in ABSENT_KEYS)
    if data.fields!=expected or len(data.hashes)!=2 or [k for k,_ in data.hashes]!=[p for p,_ in PKG_FILES] or not all(H.fullmatch(h) for _,h in data.hashes):
        raise SafetyError('Этап 9G: данные снимка не совпали со строгим составом.')
    body={
      'protocol': PROTOCOL, 'model':'RN02','firmware':'MiWiFi 1.0.64',
      'scope':'ONLY_EXACT_LEGACY_LANGUAGE_UCI_FIELDS',
      'router_write':'NONE','cleanup_authorized':'NO','rollback_ready':'NO',
      'uci_snapshot_complete':'NO',
      'note':'Hash of whole luci/firewall config but NO contents of other options. '
             'Only the fixed language fields are snapshotted; Chinese/unknown fields and SSH untouched. '
             'Not executable; do not treat as complete restore image.',
      'uci_config_sha256':dict(data.hashes),
      'verified_fields': [{'id':k,'uci_path':p,'presence':'absent' if v is None else 'present',
                           'exact_value':v} for k,p,v in EXACT_KEYS]+[
                          {'id':k,'uci_path':p,'presence':'absent','exact_value':None} for k,p in ABSENT_KEYS],
    }
    encoded=(json.dumps(body,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode('utf-8')
    with io.BytesIO() as buf:
        with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
            z.writestr('uci_language_fields.json',encoded)
        payload=buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        if z.testzip() or z.namelist()!=['uci_language_fields.json'] or z.read('uci_language_fields.json')!=encoded:
            raise SafetyError('Этап 9G: локальный ZIP повреждён.')
    return payload


@dataclass(frozen=True)
class UciBackupReceipt:
    size:int
    sha256:str
    fields_count:int
    def text(self,lang='ru')->str:
        if lang=='en':
            return (f'Stage 9G — exact scoped UCI snapshot on PC.\nprotocol={PROTOCOL}\n'
               f'fields_verified={self.fields_count}\nzip_size={self.size}\nzip_sha256={self.sha256}\n'
               'router_write=NONE\nuci_snapshot_complete=NO\ncleanup_authorized=NO\nrollback_ready=NO\n'
               'Other UCI keys, SSH settings and complete emergency restoration NOT backed up. Keep ZIP private.\n')
        return (f'Этап 9G — проверенный снимок отдельных языковых полей UCI на ПК.\nprotocol={PROTOCOL}\n'
           f'fields_verified={self.fields_count}\nzip_size={self.size}\nzip_sha256={self.sha256}\n'
           'router_write=NONE\nuci_snapshot_complete=NO\ncleanup_authorized=NO\nrollback_ready=NO\n'
           'Остальные ключи UCI, настройки SSH и аварийное восстановление НЕ сохранены. ZIP храните у себя.\n')


def save_private_uci_backup(data:VerifiedUciFields, destination:str|Path)->UciBackupReceipt:
    """Create a never-overwrite private ZIP; same atomic/link semantics as 9E."""
    p=Path(destination)
    if p.suffix.lower()!='.zip' or not p.parent.is_dir() or p.exists() or p.is_symlink():
        raise SafetyError('Этап 9G: укажите новое имя ZIP в существующей папке.')
    payload=_archive_bytes(data)
    fd,tmp=tempfile.mkstemp(prefix='.be6500-9g-',suffix='.tmp',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(payload);f.flush();os.fsync(f.fileno())
        os.link(tmp,p)
        if p.read_bytes()!=payload:
            try:p.unlink()
            finally:raise SafetyError('Этап 9G: проверка сохранённого ZIP не пройдена.')
        return UciBackupReceipt(len(payload),hashlib.sha256(payload).hexdigest(),len(EXACT_KEYS)+len(ABSENT_KEYS))
    except FileExistsError:
        raise SafetyError('Этап 9G: файл уже существует; перезапись запрещена.') from None
    except OSError:
        raise SafetyError('Этап 9G: локальное сохранение не удалось; нужен доступный NTFS-диск.') from None
    finally:
        try:os.unlink(tmp)
        except FileNotFoundError:pass
