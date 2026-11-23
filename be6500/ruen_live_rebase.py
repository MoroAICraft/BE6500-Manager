"""9AB: offline-only, exact RU/EN template rebasing on private 9AA snapshot.

NEVER connects to a router, writes UCI, starts SSH, or authorizes installation.
The owner selects the private 9AA ZIP on their PC.  The result is a private
install *candidate*, not an installer. All runtime template bytes are local-only.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import zipfile

from .core import SafetyError
from .ruen_originals_backup import TARGETS, PROTOCOL as BACKUP_PROTOCOL
from .ruen_payload_gate import candidate_path, verify_candidate

PROTOCOL = 'BE6500_RUEN_LIVE_REBASE_9AB'
# User-supplied 9AA receipt (SHA-256 of entire private backup ZIP, not its contents).
RECEIPT_BACKUP_SHA256 = '43b01095537323472c1e76115b90989d1c00f316149d8f4d111ce5817d33f3c9'
SHA = re.compile(r'[a-f0-9]{64}\Z')
TARGET_KEYS = ('ru','en','gjs','sysinfo','sysinfo_ap')
REF_HASH = {
    'gjs': 'cf72a0619bf64ee848935365225f1210f409c573fad962d0b25ec7391e71098f',
    'sysinfo': '636f8735333a62e2fb9cb5856e0a86ca36c0670fcf0a1aedf8d90844c51d27e1',
    'sysinfo_ap': '3a2ff8398a497d356836eb757848639424227aba2d8e0d1fda3806cc472816f9',
}
FILES_IN_PAYLOAD = {
    'ru': 'languages/base.ru.lmo',
    'en': 'languages/base.en.lmo',
    'gjs': 'templates/inc/g.js.htm',
    'sysinfo': 'templates/inc/sysinfo.htm',
    'sysinfo_ap': 'templates/inc/sysinfo_ap.htm',
}

def _h(b:bytes):
    return hashlib.sha256(b).hexdigest()

def _pattern(element, before, after):
    def make(text):
        return (f'id="{element}"').encode('utf-8') + b' class=' + text
    # We deliberately pin a full local HTML fragment, never replace all occurrences
    # of the same Chinese word across unrelated UI controls.
    return make(before.encode('utf-8')), make(after.encode('utf-8'))

# Exact fragments extracted from the existing stage-8 snapshot and v6 candidate.
REPL = {
    'gjs': [
        (b'id="toReboot"><%:' + '重启'.encode('utf-8') + b'%>',
         b'id="toReboot"><%:' + '重新启动路由器'.encode('utf-8') + b'%>'),
    ],
    'sysinfo': [
        (b'id="btnReset" class="btn btn-primary btn-l"><span><%:' + '立即恢复'.encode('utf-8') + b'%>',
         b'id="btnReset" class="btn btn-primary btn-l"><span><%:' + '重置路由器设置'.encode('utf-8') + b'%>'),
        (b'id="btnUploadconfig" class="btn btn-dft btn-m"><span><%:' + '立即恢复'.encode('utf-8') + b'%>',
         b'id="btnUploadconfig" class="btn btn-dft btn-m"><span><%:' + '从备份恢复设置'.encode('utf-8') + b'%>'),
    ],
    'sysinfo_ap': [
        (b'id="btnReset" class="btn btn-primary btn-l"><span><%:' + '立即恢复'.encode('utf-8') + b'%>',
         b'id="btnReset" class="btn btn-primary btn-l"><span><%:' + '重置路由器设置'.encode('utf-8') + b'%>'),
        (b'id="btnUploadconfig" class="btn btn-dft btn-m"><span><%:' + '立即恢复'.encode('utf-8') + b'%>',
         b'id="btnUploadconfig" class="btn btn-dft btn-m"><span><%:' + '从备份恢复设置'.encode('utf-8') + b'%>'),
    ],
}


def _one_change(data:bytes,before:bytes,after:bytes,label:str):
    if data.count(before)!=1 or before==after or after in data:
        raise SafetyError('RU/EN 9AB: неоднозначная строка шаблона '+label+'; установка не разрешена.')
    return data.replace(before,after,1)


def _verified_zip_bytes(data:bytes, max_members:int, max_total:int):
    try:
        z=zipfile.ZipFile(io.BytesIO(data))
        members=z.infolist()
        if not (1<=len(members)<=max_members) or len({x.filename for x in members})!=len(members):
            raise ValueError('bad members')
        if sum(x.file_size for x in members)>max_total:
            raise ValueError('oversized archive')
        for x in members:
            if x.filename.startswith('/') or '\\' in x.filename or '..' in x.filename.split('/') or x.is_dir():
                raise ValueError('unsafe entry')
        if z.testzip() is not None:
            raise ValueError('CRC failure')
        return z
    except (ValueError,zipfile.BadZipFile,RuntimeError,EOFError):
        raise SafetyError('RU/EN 9AB: повреждённый или неожиданный приватный ZIP.') from None


def load_9aa(path:Path, expected_sha:str=RECEIPT_BACKUP_SHA256):
    """Read owner-only ZIP, validate every saved file SHA and metadata."""
    if not SHA.fullmatch(expected_sha):
        raise SafetyError('RU/EN 9AB: неверная сумма из квитанции 9AA.')
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size>1_100_000:
            raise ValueError('bad snapshot file')
        b=path.read_bytes()
    except (OSError,ValueError):
        raise SafetyError('RU/EN 9AB: приватная копия 9AA не найдена или недопустима.') from None
    if _h(b)!=expected_sha:
        raise SafetyError('RU/EN 9AB: выбранная копия 9AA не соответствует квитанции; отказ.')
    z=_verified_zip_bytes(b,6,1_100_000)
    try:
        manifest=json.loads(z.read('manifest.json'))
        if manifest.get('protocol')!=BACKUP_PROTOCOL or manifest.get('device')!='Xiaomi BE6500 RN02' or manifest.get('firmware')!='MiWiFi 1.0.64':
            raise ValueError('wrong provenance')
        if manifest.get('installation_authorized') is not False or manifest.get('factory_origin_verified') is not False or manifest.get('template_rebase_required') is not True or manifest.get('router_write')!='NONE':
            raise ValueError('unexpected backup state')
        if manifest.get('baseline_kind')!='CURRENT_LIVE_BYTES_NOT_FACTORY_ASSERTION':
            raise ValueError('unexpected origin')
        for field in ('baseline_luci_sha256','baseline_firewall_sha256'):
            if not SHA.fullmatch(manifest.get(field,'')):
                raise ValueError('wrong config baseline')
        entries=manifest['files']
        if set(entries)!=set(TARGET_KEYS):
            raise ValueError('wrong target set')
        expected_names={'manifest.json'}
        files={}
        for key,source,_,limit in TARGETS:
            entry=entries[key]
            if entry.get('source_path')!=source:
                raise ValueError('wrong source path')
            if key in REF_HASH and entry.get('present') is not True:
                raise ValueError('missing template')
            if entry.get('present') is not True:
                if entry.get('archive_name') is not None or entry.get('meta') is not None:
                    raise ValueError('unexpected absent metadata')
                files[key]=None
                continue
            arc='files/'+key+'.bin'
            if entry.get('archive_name')!=arc:
                raise ValueError('unexpected filename')
            expected_names.add(arc)
            raw=z.read(arc)
            meta=entry['meta']
            if not isinstance(meta,dict) or not re.fullmatch(r'[0-7]{3,4}',meta.get('mode','')):
                raise ValueError('mode mismatch')
            for field in ('uid','gid'):
                if type(meta.get(field)) is not int or not 0<=meta[field]<2**32:
                    raise ValueError('bad ownership')
            if meta.get('nlink')!=1 or meta.get('size')!=len(raw) or len(raw)>limit or not SHA.fullmatch(meta.get('sha256','')) or _h(raw)!=meta['sha256']:
                raise ValueError('bad file integrity')
            if key in REF_HASH and (meta.get('factory_origin_verified') is not False or meta.get('matches_stage8_xmir_active_capture') not in (True,False)):
                raise ValueError('incorrect reference flag')
            files[key]=raw
        if set(z.namelist())!=expected_names:
            raise ValueError('unexpected ZIP members')
        return manifest,files
    except (ValueError,KeyError,TypeError,zipfile.BadZipFile,UnicodeError):
        raise SafetyError('RU/EN 9AB: копия 9AA имеет несоответствующие метаданные; отказ.') from None
    finally:
        z.close()


def _read_v6(path:Path):
    verify_candidate(path)
    b=path.read_bytes()
    z=_verified_zip_bytes(b,30,3_000_000)
    prefix='BE6500_RU_EN_V6/'
    try:
        m=json.loads(z.read(prefix+'manifest.json'))
        if (m.get('can_install_to_router') is not False or
                m.get('state')!='OFFLINE_PREPARATION_NOT_DEVICE_INSTALLER' or
                set(m.get('artifacts',{}))!=set(FILES_IN_PAYLOAD.values()) or
                m.get('target')!={'firmware':'1.0.64','model':'RN02'}):
            raise ValueError('bad candidate')
        files={}
        for key,rel in FILES_IN_PAYLOAD.items():
            raw=z.read(prefix+'candidate/'+rel)
            item=m['artifacts'][rel]
            if len(raw)!=item['size'] or _h(raw)!=item['sha256']:
                raise ValueError('candidate mismatch')
            files[key]=raw
        return files
    except (ValueError,KeyError,TypeError,zipfile.BadZipFile):
        raise SafetyError('RU/EN 9AB: неподтверждённая RU/EN v6; отказ.') from None
    finally:
        z.close()


def make_rebased_files(snapshot_files:dict, v6_files:dict):
    """Check that our only template modifications are the 3 pinned UI anchors.

    Live bytes may differ outside those anchors. NEVER overwrite those unrelated
    changes. The reconstructed output is based on live snapshot bytes.
    """
    out={};operations=0
    for key in ('gjs','sysinfo','sysinfo_ap'):
        raw=v6_files[key]
        # Prove v6 candidate = known stage8 sample with *only* our declared edits.
        for before,after in REPL[key]:
            raw=_one_change(raw,after,before,key+'/inverse')
        if _h(raw)!=REF_HASH[key]:
            raise SafetyError('RU/EN 9AB: v6 содержит неподтверждённые изменения шаблона '+key+'.')
        live=snapshot_files[key]
        for before,after in REPL[key]:
            live=_one_change(live,before,after,key)
            operations+=1
        # An exact inverse proves the recovered bytes match the private baseline.
        recovered=live
        for before,after in REPL[key]:
            recovered=_one_change(recovered,after,before,key+'/roundtrip')
        if recovered!=snapshot_files[key]:
            raise SafetyError('RU/EN 9AB: неполная обратимость изменения '+key+'.')
        out[key]=live
    out['ru']=v6_files['ru']
    out['en']=v6_files['en']
    return out,operations


class Receipt:
    def __init__(self,state,backup_sha,rebased_sha,changed_anchors,templates_old_match):
        self.state=state;self.backup_sha=backup_sha;self.rebased_sha=rebased_sha
        self.changed_anchors=changed_anchors;self.templates_old_match=templates_old_match
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN private offline rebase',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'private_baseline_9aa_sha256='+self.backup_sha,
            'private_rebased_package_sha256='+self.rebased_sha,
            'source_templates=3',
            'templates_matching_old_stage8_capture='+str(self.templates_old_match),
            'live_template_changes_rebased='+str(self.changed_anchors),
            'existing_language_catalogs=0',
            'candidate_language_catalogs=2',
            'baseline_kind=CURRENT_LIVE_NOT_FACTORY_ASSERTION',
            'source_xmir_scripts_included=NO',
            'live_router_state_rechecked=NO',
            'install_authorized=NO',
            'router_write=NONE',
            'ssh_root_modified=NO',
            'xmir_modified=NO',
            'private_contents_exported=NO',
            ''))


def rebase_private_9aa(snapshot, destination, *, expected_sha=RECEIPT_BACKUP_SHA256, payload=None):
    """Run on PC only. Never overwrites existing files or prints private bytes."""
    source=Path(snapshot); dest=Path(destination)
    if dest.exists() or dest.is_symlink():
        raise SafetyError('RU/EN 9AB: файл назначения уже существует, перезапись запрещена.')
    manifest, files=load_9aa(source,expected_sha)
    if files['ru'] is not None or files['en'] is not None:
        raise SafetyError('RU/EN 9AB: в 9AA найдены старые языковые файлы; требуется отдельный план отката.')
    payload=Path(payload) if payload is not None else candidate_path()
    v6=_read_v6(payload)
    out,operations=make_rebased_files(files,v6)
    # This ZIP is PRIVATE: rendered templates may contain local device data.
    recipe={
        'protocol':PROTOCOL,'device':'Xiaomi BE6500 RN02','firmware':'MiWiFi 1.0.64',
        'kind':'PRIVATE_OFFLINE_INSTALL_CANDIDATE', 'not_an_installer':True,
        'install_authorized':False,'router_write':'NONE',
        'private_baseline_9aa_sha256':_h(source.read_bytes()),
        'offline_payload_v6_sha256':_h(payload.read_bytes()),
        'luci_config_sha256':manifest['baseline_luci_sha256'],
        'firewall_config_sha256':manifest['baseline_firewall_sha256'],
        'template_origin_factory_verified':False,
        'sources':{}, 'targets':{},
    }
    for key,path,_,_ in TARGETS:
        original=manifest['files'][key]
        recipe['sources'][key]={'path':path,'present':original['present'],'sha256':original['meta']['sha256'] if original['present'] else None,
                                'mode':original['meta']['mode'] if original['present'] else None,
                                'uid':original['meta']['uid'] if original['present'] else None,
                                'gid':original['meta']['gid'] if original['present'] else None}
        recipe['targets'][key]={'path':path,'sha256':_h(out[key]),'size':len(out[key]),'name':'payload/'+key+'.bin'}
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for key in TARGET_KEYS:
            z.writestr('payload/'+key+'.bin',out[key])
        z.writestr('recipe.json',json.dumps(recipe,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    archive=buf.getvalue()
    z=_verified_zip_bytes(archive,6,900_000)
    try:
        for key in TARGET_KEYS:
            if z.read('payload/'+key+'.bin')!=out[key]:
                raise SafetyError('RU/EN 9AB: ошибка сохранения кандидатных файлов.')
    finally:z.close()
    try:
        fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            with os.fdopen(fd,'wb') as fp:
                fp.write(archive);fp.flush();os.fsync(fp.fileno())
        except Exception:
            dest.unlink(missing_ok=True)
            raise
    except OSError:
        raise SafetyError('RU/EN 9AB: невозможно создать приватный ZIP на компьютере.') from None
    return Receipt('OFFLINE_REBASE_READY_INSTALL_NOT_STARTED',_h(source.read_bytes()),_h(archive),operations,
                   sum(manifest['files'][k]['meta']['matches_stage8_xmir_active_capture'] for k in REF_HASH))
