"""Offline RU/EN v11 correction over v10. No router I/O or persistent changes.

The dual-WAN template is pinned to the exact Stage8 read-only baseline; the
live router must match that original hash before any separate RAM overlay.
"""
from pathlib import Path
import hashlib, json, zipfile
from .core import SafetyError
from .ruen_live_rebase import _verified_zip_bytes
from . import ruen_v8_rebase as v8, ruen_v10_rebase as v10
from .ruen_v10_trial import MAX_SIZE as V10_SIZES

PIN = '23fbba74815f41aad09448286b580734873b043557258632f131cd34c2331f92'
NAME = 'RU_EN_v11_OFFLINE_CANDIDATE_NOT_INSTALLER.zip'
STOCK_DUALWAN_SHA = 'fd1e4bc56b54ff3e13decc44ac086ef1ec2469ce95c6c773cc1aa0627411c371'
DUALWAN_PATH = '/usr/lib/lua/luci/view/web/inc/dual-wan.htm'
MAX_SIZE = {**V10_SIZES, 'dualwan': 17000}

def sha(data): return hashlib.sha256(data).hexdigest()
def bundled(): return v8.bundled().with_name(NAME)

def load_candidate(path=None):
    p=Path(path) if path is not None else bundled()
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size>500000: raise ValueError()
        raw=p.read_bytes()
        if sha(raw)!=PIN: raise ValueError()
        with _verified_zip_bytes(raw,5,1000000) as z:
            names={'base.ru.lmo','base.en.lmo','dual-wan.htm','changes.json','manifest.json'}
            if set(z.namelist())!=names: raise ValueError()
            m=json.loads(z.read('manifest.json'))
            if (m['protocol']!='BE6500_V11_OFFLINE_CANDIDATE' or
                m['base_v10_sha256']!=v10.PIN or m['stock_dualwan_sha256']!=STOCK_DUALWAN_SHA or
                m['install_authorized'] is not False or m['router_write']!='NONE'):raise ValueError()
            payload={k:z.read(k) for k in names-{'manifest.json'}}
            if set(m['files'])!=set(payload) or any(sha(b)!=m['files'][k] for k,b in payload.items()):raise ValueError()
            changes=json.loads(payload['changes.json'])
            rules=changes['dual_wan_literal_rules']
            if rules!=12 or m['dual_wan_rules']!=12 or len(changes['catalog'])!=m['catalog_changes']:raise ValueError()
            dual=payload['dual-wan.htm'];original=dual
            for key_text in changes['wrapped_keys']:
                key=key_text.encode('utf-8')
                match=b'><%:'+key+b'%><'
                if original.count(match)!=1:raise ValueError()
                original=original.replace(match,b'>'+key+b'<',1)
            if sha(original)!=STOCK_DUALWAN_SHA or len(original)!=m['stock_dualwan_bytes']:raise ValueError()
            if sha(dual)!=m['patched_dualwan_sha256']:raise ValueError()
            return {'ru':payload['base.ru.lmo'], 'en':payload['base.en.lmo'], 'dualwan':dual}
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,zipfile.BadZipFile):
        raise SafetyError('RU/EN v11: встроенный кандидат повреждён или не соответствует v10.') from None

def apply(files):
    candidate=load_candidate();v10_langs,_=v10.load_candidate()
    if set(files)!=set(V10_SIZES) or any(files[k]!=v10_langs[k] for k in ('ru','en')):
        raise SafetyError('RU/EN v11: исходные словари v10 не совпадают.')
    result=dict(files);result.update(candidate)
    if set(result)!=set(MAX_SIZE) or any(not isinstance(b,bytes) or not 0<len(b)<=MAX_SIZE[k] for k,b in result.items()):
        raise SafetyError('RU/EN v11: неподтверждённый состав или размер файлов.')
    return result

def prepare_project(path):
    plan,m9aa,m9ad,files=v10.prepare_project(path)
    return plan,m9aa,m9ad,apply(files)

class Receipt(v8.Receipt):
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / 1.0.64 — RU/EN v11 offline preparation',
            'protocol=BE6500_RUEN_V11_OFFLINE_REBASE','state=OFFLINE_V11_VERIFIED_NOT_INSTALLED',
            'project_archives=5_VERIFIED','v8_template_rules=8_VERIFIED',
            'v9_template_rules=4_VERIFIED','v10_template_rules=2_VERIFIED',
            'v11_catalog_changes=64_VERIFIED','v11_dualwan_template=STAGE8_PINNED',
            'v11_candidate_sha256='+PIN,'bound_payload_set_sha256='+self.digest,
            'router_write=NONE','trial_started=NO','permanent_install=NO','private_contents_exported=NO',''))

def verify_project(path):return Receipt(prepare_project(path)[3])
