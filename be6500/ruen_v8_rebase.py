"""Private, offline v8 preparation. Reconstruct v7 from pinned original ZIPs,
then apply the pinned v8 rules without substituting historical source files.
No device contact, no plaintext credentials, no private output files.
"""
from pathlib import Path
import hashlib, json, re, io, sys, zipfile
from .core import SafetyError
from .ruen_live_rebase import _verified_zip_bytes
from .ruen_v7_trial_9af import load_9ae, MAX_SIZE
from .xmir_one_byte_switch import create_plan
from . import ruen_project

PIN='35ff8b201b357f8a87aad7873e740ae075eb789dc719dcca229951542c78635c'
NAME='RU_EN_v8_OFFLINE_CANDIDATE_NOT_INSTALLER.zip'
PREFIX='BE6500_RU_EN_V8/'
TEMPLATES={'index.htm':'index','apindex.htm':'apindex','inc/sysinfo.htm':'sysinfo','inc/sysinfo_ap.htm':'sysinfo_ap'}

def sha(b):return hashlib.sha256(b).hexdigest()

def bundled():
    root=Path(sys.executable).resolve().parent if getattr(sys,'frozen',False) else Path(__file__).resolve().parent.parent
    return root/'localization_payload'/NAME

def _exact_patch(raw,rules,label):
    """Exact fragment matches; undo with recorded positions, not global replacement.
    New fragments can legitimately be equal (two JS version assignments).
    """
    original=raw; history=[]
    for rule in rules:
        old=rule['old'].encode('utf-8');new=rule['new'].encode('utf-8');n=rule['count']
        if not old or not new or old==new or type(n) is not int or n<1:
            raise SafetyError('RU/EN v8: неверное правило '+label+'.')
        positions=[m.start() for m in re.finditer(re.escape(old),raw)]
        if len(positions)!=n:
            raise SafetyError('RU/EN v8: несовпадение шаблона '+label+'; без изменений.')
        before=raw;parts=[];last=0;offsets=[];delta=0
        for p in positions:
            parts.extend((raw[last:p],new));last=p+len(old)
            offsets.append(p+delta);delta+=len(new)-len(old)
        parts.append(raw[last:]);raw=b''.join(parts)
        history.append((old,new,offsets,before))
    undo=raw
    for old,new,offsets,before in reversed(history):
        for p in reversed(offsets):
            if undo[p:p+len(new)]!=new:raise SafetyError('RU/EN v8: обратная проверка '+label+'.')
            undo=undo[:p]+old+undo[p+len(new):]
        if undo!=before:raise SafetyError('RU/EN v8: обратная проверка '+label+'.')
    if undo!=original:raise SafetyError('RU/EN v8: исходник не восстановился.')
    return raw

def load_candidate(path=None):
    p=Path(path) if path is not None else bundled()
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size>500000:raise ValueError()
        raw=p.read_bytes()
        if sha(raw)!=PIN:raise ValueError()
        with _verified_zip_bytes(raw,14,800000) as z:
            manifest=json.loads(z.read(PREFIX+'manifest.json'))
            if (manifest['protocol']!='BE6500_V8_OFFLINE_CANDIDATE' or manifest['install_authorized'] is not False or manifest['router_write']!='NONE'):raise ValueError()
            members=manifest['files']
            if set(z.namelist())!={PREFIX+'manifest.json'}|{PREFIX+k for k in members}:raise ValueError()
            data={k:z.read(PREFIX+k) for k in members}
            if any(sha(v)!=members[k] for k,v in data.items()):raise ValueError()
            rules=json.loads(data['changes.json'])['template_rules']
            if len(rules)!=8 or set(x['template'] for x in rules)!=set(TEMPLATES):raise ValueError()
            groups={k:[x for x in rules if x['template']==k] for k in TEMPLATES}
            for key in TEMPLATES:
                if _exact_patch(data['reference_v7_or_v6/'+key],groups[key],key)!=data['candidate/templates/'+key]:raise ValueError()
            return {k:data['candidate/languages/base.'+k+'.lmo'] for k in ('ru','en')},groups
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RuntimeError,zipfile.BadZipFile):
        raise SafetyError('RU/EN v8: встроенный кандидат повреждён или не соответствует проверенной сборке.') from None

def prepare(b9l,b9aa,b9ab,b9ad,b9ae):
    m9aa,m9ad,old=load_9ae(b9aa,b9ab,b9ad,b9ae)
    plan=create_plan(b9l)
    if m9aa['baseline_firewall_sha256']!=plan.disabled_sha or m9aa['baseline_luci_sha256']!=plan.luci_sha:
        raise SafetyError('RU/EN v8: несовместимые конфигурационные копии.')
    langs,rules=load_candidate();files=dict(old);files.update(langs)
    for name,key in TEMPLATES.items():files[key]=_exact_patch(old[key],rules[name],name)
    if set(files)!=set(MAX_SIZE) or any(not isinstance(b,bytes) or not 0<len(b)<=MAX_SIZE[k] for k,b in files.items()):
        raise SafetyError('RU/EN v8: неверный состав или размер файлов.')
    return plan,m9aa,m9ad,files

def prepare_project(path):
    with ruen_project.project_paths(path,tuple(ruen_project.PINS)) as ps:return prepare(*ps)

class Receipt:
    def __init__(self,files):
        self.digest=sha(json.dumps({k:sha(v) for k,v in files.items()},sort_keys=True,separators=(',',':')).encode('ascii'))
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / 1.0.64 — RU/EN v8 offline preparation',
        'protocol=BE6500_RUEN_V8_OFFLINE_REBASE','state=OFFLINE_V8_VERIFIED_NOT_INSTALLED',
        'project_archives=5_VERIFIED','template_rules=8_VERIFIED','candidate_sha256='+PIN,
        'bound_payload_set_sha256='+self.digest,'router_write=NONE','trial_started=NO',
        'permanent_install=NO','private_contents_exported=NO',''))

def verify_project(path):
    return Receipt(prepare_project(path)[3])
