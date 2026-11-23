"""9AD — read-only private backup of live screen templates for RU/EN v7.

All payload remains inside a locally selected ZIP. This operation cannot
change router files, UCI, cron, SSH, firewall, web UI or active mounts.
"""
from __future__ import annotations
import base64
import binascii
import io
import json
import os
from pathlib import Path
import re
import zipfile
from dataclasses import dataclass
from hashlib import sha256

from .core import SafetyError
from .ruen_live_rebase import load_9aa
from .ruen_originals_backup import guard_command, _gate_inventory
from .router_language_diagnostics import inspect_language_inventory
from .xmir_one_byte_switch import create_plan

PROTOCOL='BE6500_RUEN_SCREEN_BACKUP_9AD'
ROOT='/usr/lib/lua/luci/view/web/'
TARGETS=(('index',ROOT+'index.htm',120000),
         ('apindex',ROOT+'apindex.htm',70000),
         ('wifi',ROOT+'setting/wifi.htm',170000))
META=re.compile(r'META\|([0-7]{3,4})\|(\d{1,10})\|(\d{1,10})\|(\d{1,5})\|(\d{1,8})\|([0-9a-f]{64})\Z')

def sha(b):return sha256(b).hexdigest()

def _read_cmd(key):
    items=[x for x in TARGETS if x[0]==key]
    if len(items)!=1:raise SafetyError('9AD: неизвестный файл.')
    _,path,limit=items[0]
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 10',
        'for x in sha256sum stat base64; do command -v "$x" >/dev/null 2>&1 || exit 11; done',
        f'[ -f {path} ] && [ -r {path} ] && [ ! -L {path} ] || exit 12',
        f'n=$(stat -c %s {path}) || exit 13',
        f'case "$n" in ""|*[!0-9]*) exit 14;; esac; [ "$n" -le {limit} ] || exit 15',
        f'h=$(sha256sum {path}) || exit 16; h=${{h%% *}}',
        f'printf "BEGIN|{PROTOCOL}|{key}\\n"',
        f'stat -c "META|%a|%u|%g|%h|%s|$h" {path} || exit 17',
        "printf 'PAYLOAD\\n'",
        f'base64 {path} || exit 18',
        f'h2=$(sha256sum {path}) || exit 19; h2=${{h2%% *}}; [ "$h" = "$h2" ] || exit 20',
        f'[ "$(stat -c %s {path})" = "$n" ] || exit 21',
        f'printf "\\nEND|{PROTOCOL}|{key}\\n"',
    ])

def _parse(key,result):
    x=[t for t in TARGETS if t[0]==key]
    if len(x)!=1 or not isinstance(result,str):raise SafetyError('9AD: неизвестные данные.')
    _,path,limit=x[0]
    if len(result)>limit*2+1100 or '\ufffd' in result or '\x00' in result:
        raise SafetyError('9AD: неожиданный объём данных.')
    p=f'BEGIN|{PROTOCOL}|{key}\n'; s=f'\nEND|{PROTOCOL}|{key}\n'
    if not result.startswith(p) or not result.endswith(s):raise SafetyError('9AD: неполный ответ.')
    body=result[len(p):-len(s)]
    metadata,sep,payload=body.partition('\nPAYLOAD\n')
    m=META.fullmatch(metadata)
    if not sep or m is None or not re.fullmatch(r'[A-Za-z0-9+/=\r\n]*',payload):
        raise SafetyError('9AD: неподтверждённый формат данных.')
    mode,uid,gid,nlink,size,digest=m.groups()
    if not 0 <= int(uid)<2**32 or not 0<=int(gid)<2**32 or int(nlink)!=1 or int(size)>limit:
        raise SafetyError('9AD: метаданные файла недопустимы.')
    try:content=base64.b64decode(payload.replace('\n','').replace('\r',''),validate=True)
    except (ValueError,binascii.Error):raise SafetyError('9AD: повреждены переданные данные.') from None
    if len(content)!=int(size) or sha(content)!=digest:
        raise SafetyError('9AD: контрольная сумма исходного файла не совпала.')
    return content,{'path':path,'mode':mode,'uid':int(uid),'gid':int(gid),'nlink':1,'size':int(size),'sha256':digest}


def _check(session,cmd,expected):
    try:rc,out,err=session.run(cmd,timeout=35,limit=256)
    except Exception:raise SafetyError('9AD: SSH-проверка прервалась; файл на ПК не создан.') from None
    if rc or err.strip() or out!=expected:raise SafetyError('9AD: изменилось состояние роутера; резервирование отменено.')


def _guard(plan):
    original=guard_command(plan)
    lines=original.splitlines()
    if lines[-1]!="printf 'READY|BE6500_RUEN_BASELINE_9AA\\n'":
        raise SafetyError('9AD: защитная проверка 9AA неожиданно изменилась.')
    # Require no old trial or other bind overlays on screen template directories.
    lines[-1:] = [
        '[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 30',
        '[ -d '+ROOT+'setting ] && [ ! -L '+ROOT+'setting ] || exit 31',
        r'''awk '$5 ~ /^\/usr\/lib\/lua\/luci\/view\/web(\/|$)/ || $5 ~ /^\/usr\/lib\/lua\/luci\/i18n(\/|$)/ {bad++} END{exit (bad!=0)}' /proc/self/mountinfo || exit 32''',
        f'printf "READY|{PROTOCOL}\\n"'
    ]
    return '\n'.join(lines)


@dataclass(frozen=True)
class Receipt:
    sha256:str
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / 1.0.64 — 9AD screen backup (read-only)',
         'protocol='+PROTOCOL,'state=LIVE_SCREEN_SNAPSHOT_SAVED',
         'extra_template_files=3','stage8_template_matches=NOT_CHECKED',
         'private_snapshot_sha256='+self.sha256,'xmir_autostart=DISABLED',
         'ssh_root_modified=NO','firewall_modified=NO','ru_en_installed=NO',
         'installation_authorized=NO','router_write=NONE','private_contents_exported=NO',''))


def backup_screen_templates(session,archive_9l,archive_9aa,destination,verified_web=None):
    dest=Path(destination)
    if dest.exists() or dest.is_symlink():raise SafetyError('9AD: файл назначения уже существует.')
    plan=create_plan(archive_9l)
    manifest_9aa,_=load_9aa(Path(archive_9aa))
    if manifest_9aa['baseline_firewall_sha256']!=plan.disabled_sha or manifest_9aa['baseline_luci_sha256']!=plan.luci_sha:
        raise SafetyError('9AD: личные копии 9L и 9AA несовместимы.')
    state=inspect_language_inventory(session,verified_web=verified_web)
    _gate_inventory(state)
    cmd=_guard(plan)
    _check(session,cmd,'READY|'+PROTOCOL+'\n')
    data={};meta={}
    for key,path,limit in TARGETS:
        try:rc,out,err=session.run(_read_cmd(key),timeout=35,limit=limit*2+1500)
        except Exception:raise SafetyError('9AD: чтение исходного файла прервано.') from None
        if rc or err.strip():raise SafetyError('9AD: невозможно безопасно прочитать шаблон.')
        content,m=_parse(key,out)
        data['files/'+key+'.bin']=content
        meta[key]=m
    if inspect_language_inventory(session,verified_web=verified_web)!=state:
        raise SafetyError('9AD: состояние роутера изменилось во время резервирования.')
    _check(session,cmd,'READY|'+PROTOCOL+'\n')
    # Rehash all three live files to reject concurrent edits before writing PC ZIP.
    verification=['[ "$(id -u)" = 0 ] || exit 10']
    for key,path,limit in TARGETS:
        h=meta[key]['sha256'];size=meta[key]['size']
        verification += [f'[ -f {path} ] && [ ! -L {path} ] || exit 12',
            f'[ "$(stat -c %s {path})" = {size} ] || exit 13',
            f'v=$(sha256sum {path}) || exit 14; [ "${{v%% *}}" = {h} ] || exit 15']
    verification += [f'printf "VERIFIED|{PROTOCOL}\\n"']
    _check(session,'\n'.join(verification),'VERIFIED|'+PROTOCOL+'\n')
    result={'protocol':PROTOCOL,'device':'Xiaomi BE6500 RN02','firmware':'MiWiFi 1.0.64',
      'router_write':'NONE','install_authorized':False,
      'baseline_9aa_sha256':sha(Path(archive_9aa).read_bytes()),
      'luci_sha256':plan.luci_sha,'firewall_sha256':plan.disabled_sha,
      'files':meta}
    with io.BytesIO() as buf:
        with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for filename,raw in sorted(data.items()):z.writestr(filename,raw)
            z.writestr('manifest.json',json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
        output=buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(output)) as z:
        if z.testzip() is not None:raise SafetyError('9AD: локальный ZIP повреждён.')
        for filename,raw in data.items():
            if z.read(filename)!=raw:raise SafetyError('9AD: нарушение сохранности резервной копии.')
    try:
        fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            with os.fdopen(fd,'wb') as f:f.write(output);f.flush();os.fsync(f.fileno())
        except Exception:
            dest.unlink(missing_ok=True);raise
    except Exception:raise SafetyError('9AD: не удалось сохранить копию на компьютере.') from None
    return Receipt(sha(output)) # no unsupported factory or stage8 assertion
