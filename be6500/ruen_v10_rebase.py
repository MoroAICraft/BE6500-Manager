"""Offline refinement of the verified v9 private rebase; no device I/O."""
from pathlib import Path
import hashlib, json, sys, zipfile
from .core import SafetyError
from .ruen_live_rebase import _verified_zip_bytes
from . import ruen_v8_rebase as v8
from . import ruen_v9_rebase as v9
from .ruen_v7_trial_9af import MAX_SIZE
PIN='c68fa821b6712fc6c76f7723ebf85edbdf7da6c848283e5de7e33c8e7952009d'
NAME='RU_EN_v10_OFFLINE_CANDIDATE_NOT_INSTALLER.zip'

def sha(b):return hashlib.sha256(b).hexdigest()

def bundled():return v8.bundled().with_name(NAME)

def load_candidate(path=None):
    p=Path(path) if path is not None else bundled()
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size>500000:raise ValueError()
        raw=p.read_bytes()
        if sha(raw)!=PIN:raise ValueError()
        with _verified_zip_bytes(raw,4,1000000) as z:
            m=json.loads(z.read('manifest.json'))
            if m['protocol']!='BE6500_V10_OFFLINE_CANDIDATE' or m['base_v9_sha256']!=v9.PIN or m['install_authorized'] is not False:raise ValueError()
            if set(z.namelist())!={'manifest.json','base.ru.lmo','base.en.lmo','changes.json'}:raise ValueError()
            names={'base.ru.lmo','base.en.lmo','changes.json'}
            if set(m['files'])!=names:raise ValueError()
            b={k:z.read(k) for k in names}
            if any(sha(v)!=m['files'][k] for k,v in b.items()):raise ValueError()
            changes=json.loads(b['changes.json']);rules=changes['rules']
            if len(rules)!=2 or set(x['template'] for x in rules)!={'gjs','wifi'} or len(changes['catalog'])!=m['catalog_changes']:raise ValueError()
            return {l:b['base.'+l+'.lmo'] for l in ('ru','en')},rules
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RuntimeError, zipfile.BadZipFile):
        raise SafetyError('RU/EN v10: встроенный кандидат повреждён или не соответствует v9.') from None

def apply(files):
    langs,rules=load_candidate()
    oldlangs,_=v9.load_candidate()
    if any(files[k]!=oldlangs[k] for k in ('ru','en')):raise SafetyError('RU/EN v10: исходные словари v9 не совпадают.')
    result=dict(files);result.update(langs)
    for key in ('gjs','wifi'):
        result[key]=v8._exact_patch(files[key],[r for r in rules if r['template']==key],key+'/v10')
    if set(result)!=set(MAX_SIZE) or any(not isinstance(b,bytes) or not 0<len(b)<=MAX_SIZE[k] for k,b in result.items()):raise SafetyError('RU/EN v10: неверный состав файлов.')
    return result

def prepare_project(path):
    plan,m,n,files=v9.prepare_project(path)
    return plan,m,n,apply(files)

class Receipt(v8.Receipt):
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / 1.0.64 — RU/EN v10 offline preparation',
          'protocol=BE6500_RUEN_V10_OFFLINE_REBASE','state=OFFLINE_V10_VERIFIED_NOT_INSTALLED',
          'project_archives=5_VERIFIED','v8_template_rules=8_VERIFIED','v9_template_rules=4_VERIFIED','v10_template_rules=2_VERIFIED',
          'candidate_sha256='+PIN,'bound_payload_set_sha256='+self.digest,'router_write=NONE',
          'trial_started=NO','permanent_install=NO','private_contents_exported=NO',''))

def verify_project(path):return Receipt(prepare_project(path)[3])
