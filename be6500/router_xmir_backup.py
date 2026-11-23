"""Stage 9E: bounded local backup of verified *language-only* legacy artifacts.

Dangerous operations are intentionally absent. Six precisely pinned file paths
are read into an explicitly selected LOCAL, private, unencrypted ZIP. This is
not a complete restoration backup: UCI ownership/values and emergency rollback
still need independent verification before XMiR cleanup can be enabled.

No remote writes, no mount/unmount, no network configuration or SSH settings.
Never upload the resulting ZIP: old script/backup bytes may be sensitive.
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
from .router_xmir_audit import FILES as AUDIT_FILES
from .router_xmir_signature import inspect_signature, SignatureReport

PROTOCOL = 'XMIR_BACKUP_9E'
MAX_PER_FILE = 512 * 1024
MAX_TOTAL = 512 * 1024
# These sizes/digests are from the user's successful stage 9A on THIS RN02.
# Any drift must stop rather than silently copying different/private material.
PINNED = (
    ('old_script', 1890, '7e7c269c89298726af634f98503c07da28aa1bd5bd79321eeaa02b526c47f8cc'),
    ('old_backup_main_lang', 6, '23f76a1a662b406bdfbd8365eb975b2605c6f0848613d02d6ec99b7e524d2693'),
    ('old_backup_sysinfo', 10395, 'ffb33b0d0179af0bc181e56bdb48ec4749dc962a0005052a15f13d74c1dde117'),
    ('stage_ru', 159464, '510aae014ddbd5a0ebca5c1e7e298431c2983d8a784051abcb8231ebb9d31c63'),
    ('stage_en', 91972, '23c25b5d68e62f6da07733fa3647e782f44c752610d20f16bc0711d72ee5e029'),
    ('active_sysinfo', 10241, '636f8735333a62e2fb9cb5856e0a86ca36c0670fcf0a1aedf8d90844c51d27e1'),
)
BY_KEY = {k: (n,h) for k,n,h in PINNED}
AUDIT_MAP = dict(AUDIT_FILES)
BASE64 = re.compile(r'[A-Za-z0-9+/=\r\n]*\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')
MODE = re.compile(r'[0-7]{3,4}\Z')
DEC = re.compile(r'(?:0|[1-9][0-9]{0,9})\Z')
assert len(PINNED) == 6 and len(BY_KEY)==6
assert sum(n for _,n,_ in PINNED) < MAX_TOTAL
assert all(k in AUDIT_MAP and SHA.fullmatch(h) for k,_,h in PINNED)


def _check_signature(snapshot: SignatureReport) -> None:
    if not isinstance(snapshot, SignatureReport):
        raise SafetyError('Этап 9E: проверка 9D не подтверждена.')
    matched = all(state=='single' and root=='yes' and fs=='tmpfs'
                  and same=='yes' and mstate=='directory' and pstate=='file'
                  for _,state,root,fs,same,mstate,pstate in snapshot.matches)
    if not matched or len(snapshot.matches)!=2:
        raise SafetyError('Этап 9E: схема XMiR отличается от проверенной.')
    fields={k:(state,size,digest) for k,state,size,digest in snapshot.preflight.files}
    # Preserve ALL 9A facts by comparing full before/after snapshots.
    for k,n,h in PINNED:
        if fields.get(k)!=('file',n,h):
            raise SafetyError('Этап 9E: файл старого XMiR изменился; экспорт заблокирован.')
    flags=dict(snapshot.preflight.inventory.flags)
    for k in ('firewall_lang','firewall_lang_enabled','mount_luci','mount_xq','firewall_ssh_ours'):
        if flags.get(k)!='yes':
            raise SafetyError('Этап 9E: нарушена проверка языкового автозапуска или SSH.')
    if flags.get('firewall_lang_path')!='expected':
        raise SafetyError('Этап 9E: неожиданное расположение языкового автозапуска.')


def build_command(key: str) -> str:
    if key not in BY_KEY:
        raise SafetyError('Этап 9E: неизвестный файл, экспорт запрещён.')
    n,h=BY_KEY[key]
    p=AUDIT_MAP[key]
    if not p.startswith('/') or not re.fullmatch(r'[A-Za-z0-9_./-]+',p) or '..' in p:
        raise SafetyError('Этап 9E: недопустимый фиксированный путь.')
    q="'"+p+"'"
    lines=[
        'command -v sha256sum >/dev/null 2>&1 || exit 11',
        'command -v stat >/dev/null 2>&1 || exit 12',
        'command -v base64 >/dev/null 2>&1 || exit 13',
        f'[ ! -L {q} ] && [ -f {q} ] && [ -r {q} ] || exit 14',
        f'[ "$(stat -c %s {q} 2>/dev/null)" = "{n}" ] || exit 15',
        f't=$(sha256sum {q} 2>/dev/null) || exit 16',
        f'h=${{t%% *}}; [ "$h" = "{h}" ] || exit 17',
        f"printf 'BEGIN|{PROTOCOL}|{key}|{n}|{h}\\n'",
        f"stat -c 'META|%a|%u|%g' {q} || exit 18",
        f"printf 'PAYLOAD\\n'",
        f'base64 {q} || exit 19',
        f't=$(sha256sum {q} 2>/dev/null) || exit 20',
        f'h=${{t%% *}}; [ "$h" = "{h}" ] || exit 21',
        f'[ "$(stat -c %s {q} 2>/dev/null)" = "{n}" ] || exit 22',
        f"printf '\\nEND|{PROTOCOL}|{key}\\n'",
    ]
    cmd='\n'.join(lines)
    if len(cmd.encode('ascii')) > 2300:
        raise RuntimeError('Stage 9E exceeded SSH command budget')
    return cmd


def _limit(n:int) -> int:
    return ((n+2)//3)*4 + n//28 + 1024


def parse_file(key: str, output: str) -> tuple[bytes,tuple[str,int,int]]:
    if key not in BY_KEY or not isinstance(output,str):
        raise SafetyError('Этап 9E: неверная структура ответа.')
    n,h=BY_KEY[key]
    if len(output)>_limit(n) or '\x00' in output or '\ufffd' in output:
        raise SafetyError('Этап 9E: недопустимый размер ответа.')
    prefix=f'BEGIN|{PROTOCOL}|{key}|{n}|{h}\nMETA|'
    if not output.startswith(prefix):
        raise SafetyError('Этап 9E: ответ не совпадает с ожидаемым файлом.')
    tail=output[len(prefix):]
    line,sep,after=tail.partition('\nPAYLOAD\n')
    parts=line.split('|') if line else []
    if not sep or len(parts)!=3:
        raise SafetyError('Этап 9E: отсутствуют метаданные файла.')
    mode_str,uid_str,gid_str=parts
    if not MODE.fullmatch(mode_str) or not DEC.fullmatch(uid_str) or not DEC.fullmatch(gid_str):
        raise SafetyError('Этап 9E: некорректные режим или владельцы файла.')
    uid=int(uid_str);gid=int(gid_str)
    if uid>2**32-1 or gid>2**32-1:
        raise SafetyError('Этап 9E: неправильный идентификатор владельца файла.')
    suffix=f'\nEND|{PROTOCOL}|{key}\n'
    if not after.endswith(suffix):
        raise SafetyError('Этап 9E: передача файла прервана.')
    encoded=after[:-len(suffix)]
    if not BASE64.fullmatch(encoded):
        raise SafetyError('Этап 9E: недопустимые символы base64.')
    try:
        raw=base64.b64decode(encoded.replace('\n','').replace('\r',''),validate=True)
    except (ValueError,binascii.Error):
        raise SafetyError('Этап 9E: повреждённые данные передачи.') from None
    if len(raw)!=n or hashlib.sha256(raw).hexdigest()!=h:
        raise SafetyError('Этап 9E: контрольная сумма переданных данных неверна.')
    return raw,(mode_str,uid,gid)


@dataclass(frozen=True)
class BackupData:
    files: tuple[tuple[str,bytes,tuple[str,int,int]], ...]


def collect_verified_backup(session, verified_web=None) -> BackupData:
    before=inspect_signature(session,verified_web=verified_web)
    _check_signature(before)
    files=[]
    for key,n,_ in PINNED:
        cmd=build_command(key)
        try:
            rc,out,err=session.run(cmd,timeout=55,limit=_limit(n))
        except Exception:
            raise SafetyError('Этап 9E: чтение прервано; резервная копия не создана.') from None
        if rc!=0 or err.strip():
            raise SafetyError('Этап 9E: SSH не подтвердил чтение файла; резервная копия не создана.')
        contents,meta=parse_file(key,out)
        files.append((key,contents,meta))
    after=inspect_signature(session,verified_web=verified_web)
    _check_signature(after)
    if before!=after:
        raise SafetyError('Этап 9E: состояние XMiR/SSH изменилось во время чтения; данные отброшены.')
    return BackupData(tuple(files))


def _zip_bytes(data:BackupData) -> bytes:
    if not isinstance(data,BackupData) or len(data.files)!=len(PINNED):
        raise SafetyError('Этап 9E: неполный набор файлов.')
    entries={}
    manifest={
        'protocol':PROTOCOL,'device':'Xiaomi BE6500 RN02','firmware':'MiWiFi 1.0.64',
        'purpose':'private forensic snapshot of selected legacy XMiR language-only artifacts',
        'router_write':'NONE','cleanup_authorized':'NO','rollback_ready':'NO',
        'warning':'UNENCRYPTED ZIP, POSSIBLY SENSITIVE. Keep private. Not a restore image. Never run included script.',
        'note':'UCI configuration, live tmpfs directories and complete recovery procedure NOT included.',
        'files':{},
    }
    for expected_key,n,h in PINNED:
        match=[(raw,meta) for key,raw,meta in data.files if key==expected_key]
        if len(match)!=1: raise SafetyError('Этап 9E: повтор или отсутствие ключа.')
        raw,meta=match[0]
        if not isinstance(raw,bytes) or len(raw)!=n or hashlib.sha256(raw).hexdigest()!=h:
            raise SafetyError('Этап 9E: исходная контрольная сумма не совпадает.')
        mode,uid,gid=meta
        if not MODE.fullmatch(mode) or not (0<=uid<2**32 and 0<=gid<2**32):
            raise SafetyError('Этап 9E: некорректная метаинформация файла.')
        arc='files/'+expected_key+'.bin'
        entries[arc]=raw
        manifest['files'][expected_key]={
            'archive_name':arc,'source_path':AUDIT_MAP[expected_key],
            'size':n,'sha256':h,'mode':mode,'uid':uid,'gid':gid}
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name in sorted(entries):z.writestr(name,entries[name])
        z.writestr('manifest.json',json.dumps(manifest,indent=2,ensure_ascii=False)+'\n')
    payload=buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        if z.testzip() is not None: raise SafetyError('Этап 9E: ZIP не прошёл проверку целостности.')
        if sorted(z.namelist())!=sorted([*entries,'manifest.json']):
            raise SafetyError('Этап 9E: неожиданные файлы архива.')
        for name,raw in entries.items():
            if z.read(name)!=raw:raise SafetyError('Этап 9E: данные ZIP отличаются от оригинала.')
    return payload


@dataclass(frozen=True)
class BackupReceipt:
    size:int
    sha256:str
    count:int
    def text(self, lang='ru') -> str:
        if lang=='en':
            return (f'Stage 9E language-only local backup verified.\nprotocol={PROTOCOL}\n'
                    'router_write=NONE\nbackup_scope=PARTIAL_LANGUAGE_FILES_ONLY\n'
                    f'files_verified={self.count}\nzip_size={self.size}\nzip_sha256={self.sha256}\n'
                    'cleanup_authorized=NO\nrollback_ready=NO\n'
                    'Keep ZIP private; it may contain sensitive legacy script text.\n'
                    'UCI values and emergency restore NOT backed up; do NOT delete XMiR.\n')
        return (f'Этап 9E — проверенная локальная копия языковых файлов XMiR.\nprotocol={PROTOCOL}\n'
                'router_write=NONE\nbackup_scope=PARTIAL_LANGUAGE_FILES_ONLY\n'
                f'files_verified={self.count}\nzip_size={self.size}\nzip_sha256={self.sha256}\n'
                'cleanup_authorized=NO\nrollback_ready=NO\n'
                'Храните ZIP только у себя: старые скрипты могут содержать чувствительные сведения.\n'
                'Настройки UCI и аварийное восстановление пока НЕ сохранены. XMiR не удалять.\n')


def save_private_backup(data:BackupData,destination:str|Path) -> BackupReceipt:
    """Never overwrite an existing archive; use a private temp and atomic hard link.

    Requires a local filesystem supporting hard links (NTFS is supported).
    This prevents race-based clobbering of previous backups on Linux/Windows.
    """
    dest=Path(destination)
    if dest.suffix.lower()!='.zip' or not dest.parent.is_dir() or dest.exists() or dest.is_symlink():
        raise SafetyError('Этап 9E: укажите новое имя ZIP в существующей частной папке.')
    payload=_zip_bytes(data)
    fd,tmp=tempfile.mkstemp(prefix='.be6500-9e-',suffix='.tmp',dir=dest.parent)
    try:
        with os.fdopen(fd,'wb') as out:
            out.write(payload);out.flush();os.fsync(out.fileno())
        os.link(tmp,dest)  # O_EXCL semantics; fails if dest exists
        if dest.read_bytes()!=payload:
            try:dest.unlink()
            finally:raise SafetyError('Этап 9E: проверка сохранённого архива завершилась ошибкой.')
        return BackupReceipt(len(payload),hashlib.sha256(payload).hexdigest(),len(PINNED))
    except FileExistsError:
        raise SafetyError('Этап 9E: файл уже существует; перезапись запрещена.') from None
    except OSError:
        raise SafetyError('Этап 9E: не удалось сохранить копию. Выберите локальный NTFS-диск.') from None
    finally:
        try:os.unlink(tmp)
        except FileNotFoundError:pass
