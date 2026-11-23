"""F1: offline immutable v10 installation plan, NOT a router installer.

Derive from the verified owner archive; never put raw bytes, credentials or
config files in the plan receipt. The in-memory payload has the same digest as
v10 RAM trial. A later, reviewed persistent implementation must validate it
again, and additionally prove boot/runtime and rollback prerequisites.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, json, re
from .core import SafetyError
from .ruen_v10_rebase import prepare_project, Receipt
from .ruen_v10_trial import MAX_SIZE, MOUNTS, MAX_EXEC_BYTES, _preflight_v10, _staged_scripts, _bounded_command
from .ruen_originals_backup import TARGETS
from .ruen_screen_backup_9ad import TARGETS as SCREENS

PROTOCOL='BE6500_RUEN_V10_PERMANENT_PLAN_F1'
HEX=re.compile('[a-f0-9]{64}\\Z')
MODE=re.compile('[0-7]{3,4}\\Z')

def sha(raw):return hashlib.sha256(raw).hexdigest()

@dataclass(frozen=True)
class FilePlan:
    key:str
    path:str
    source_sha256:str|None
    target_sha256:str
    size:int
    mode:str
    uid:int
    gid:int

@dataclass(frozen=True)
class PermanentPlan:
    files:tuple[FilePlan,...]
    payload_set_sha256:str
    baseline_luci_sha256:str
    baseline_firewall_sha256:str
    def receipt(self):
        # No source hashes, device identifiers, config hashes or path to the owner's archive.
        return '\n'.join(('protocol='+PROTOCOL,
            'state=OFFLINE_PLAN_READY_NOT_INSTALLER', 'payload_files=8', 'mountpoints=5',
            'bound_payload_set_sha256='+self.payload_set_sha256,
            'boot_hook=NOT_APPROVED', 'persistent_write=NOT_AUTHORIZED',
            'independent_recovery=NOT_PROVEN','router_write=NONE',''))


def _metadata(meta, limit):
    if (not isinstance(meta,dict) or not isinstance(meta.get('sha256'),str) or not HEX.fullmatch(meta['sha256'])
            or not isinstance(meta.get('mode'),str) or not MODE.fullmatch(meta['mode'])
            or any(type(meta.get(x)) is not int or not 0<=meta[x]<2**32 for x in ('uid','gid'))
            or type(meta.get('size')) is not int or not 0<meta['size']<=limit or meta.get('nlink')!=1):
        raise ValueError('bad baseline metadata')
    return meta['sha256'],meta['mode'],meta['uid'],meta['gid']


def prepare_from_verified(plan,m,n,payload):
    try:
        if set(payload)!=set(MAX_SIZE) or len(MOUNTS)!=5 or any(type(b) is not bytes or not 0<len(b)<=MAX_SIZE[k] for k,b in payload.items()):raise ValueError('payload scope')
        if (set(m['files'])!={k for k,*_ in TARGETS} or set(n['files'])!={k for k,*_ in SCREENS}
                or m['baseline_luci_sha256']!=plan.luci_sha or m['baseline_firewall_sha256']!=plan.disabled_sha
                or n['luci_sha256']!=plan.luci_sha or n['firewall_sha256']!=plan.disabled_sha
                or any(not isinstance(x,str) or not HEX.fullmatch(x) for x in (plan.luci_sha,plan.disabled_sha))):
            raise ValueError('baseline binding')
        rows=[]
        for key,path,_,limit in TARGETS:
            item=m['files'][key]
            if item['source_path']!=path: raise ValueError('path mismatch')
            if item['present'] is True: source,mode,uid,gid=_metadata(item['meta'],limit)
            elif key in ('ru','en') and item['present'] is False and item['meta'] is None: source,mode,uid,gid=None,'644',0,0
            else: raise ValueError('template absent')
            rows.append(FilePlan(key,path,source,sha(payload[key]),len(payload[key]),mode,uid,gid))
        for key,path,limit in SCREENS:
            item=n['files'][key]
            if item['path']!=path:raise ValueError('path mismatch')
            source,mode,uid,gid=_metadata(item,limit)
            rows.append(FilePlan(key,path,source,sha(payload[key]),len(payload[key]),mode,uid,gid))
        # Confirm that the existing RAM transaction fits the supported SSH command
        # limit on these exact bytes. This does NOT approve a future boot script.
        steps=(_preflight_v10(plan,m,n),*_staged_scripts(payload,m,n))
        for i,s in enumerate(steps): _bounded_command(s,'offline_f1_'+str(i))
        return PermanentPlan(tuple(rows),Receipt(payload).digest,plan.luci_sha,plan.disabled_sha)
    except (KeyError,ValueError,TypeError,AttributeError):
        raise SafetyError('F1: несовместимый состав локализации или метаданные. Установка не разрешена.') from None


def prepare(project):return prepare_from_verified(*prepare_project(project))


def verify_payload(plan,payload):
    """Check before a future explicit stage; never authorize remote writes."""
    if (not isinstance(plan,PermanentPlan) or set(payload)!=set(MAX_SIZE)
            or len(plan.files)!=len(MAX_SIZE) or {f.key for f in plan.files}!=set(MAX_SIZE)
            or any(type(payload[f.key]) is not bytes or len(payload[f.key])!=f.size or sha(payload[f.key])!=f.target_sha256 for f in plan.files)
            or Receipt(payload).digest!=plan.payload_set_sha256):
        raise SafetyError('F1: состав или контрольная сумма локализации изменилась.')
    return True
