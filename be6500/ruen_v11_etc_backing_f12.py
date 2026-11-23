"""F12: bounded read-only refinement of F11 `other` filesystem backing.

Reads only /proc/mounts (no mount sources exported); does not infer reboot
persistence. Refuses inconsistent snapshots and cannot perform an install.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_boot_backing_f11 as f11

PROTOCOL = 'BE6500_RUEN_V11_ETC_BACKING_DETAIL_F12'
FIELDS = (
    'etc_fstype','etc_mount_mode','etc_mount_scope',
    'init_fstype','init_mount_mode','init_mount_scope',
    'rc_fstype','rc_mount_mode','rc_mount_scope',
    'init_shares_etc_mount','rc_shares_etc_mount',
)
KINDS={'ramfs','tmpfs','overlay','ubifs','squashfs','jffs2','f2fs',
       'ext4','rootfs','other','unknown'}
ALLOWED={
    **{key:KINDS for key in ('etc_fstype','init_fstype','rc_fstype')},
    **{key:{'ro','rw','unknown'} for key in ('etc_mount_mode','init_mount_mode','rc_mount_mode')},
    **{key:{'root','direct','parent','unknown'} for key in ('etc_mount_scope','init_mount_scope','rc_mount_scope')},
    **{key:{'yes','no','unknown'} for key in ('init_shares_etc_mount','rc_shares_etc_mount')},
}


def command()->str:
    # Never print mount sources, raw paths, IDs, full options or upperdirs.
    # Mount ID is only an internal AWK array index for exact same-mount checks.
    awk=r'''awk '
      function covers(t,m) {return m=="/" || t==m || index(t,m"/")==1}
      function emit(t,k,    i,best,n,sel,kind,mode,ro,rw,parts,p,j,scope) {
        best=0; n=0; sel=0
        for(i=1;i<=count;i++) if(covers(t,mp[i])) {
          if(length(mp[i])>best) {best=length(mp[i]); n=1; sel=i}
          else if(length(mp[i])==best) {n++}
        }
        if(n!=1) {
          printf "%s_fstype=unknown\n%s_mount_mode=unknown\n%s_mount_scope=unknown\n",k,k,k
          chosen[k]=0
          return
        }
        chosen[k]=sel
        kind=fs[sel]
        if(kind!="ramfs" && kind!="tmpfs" && kind!="overlay" && kind!="ubifs" && kind!="squashfs" && kind!="jffs2" && kind!="f2fs" && kind!="ext4" && kind!="rootfs") kind="other"
        ro=0; rw=0
        p=split(opts[sel],parts,",")
        for(j=1;j<=p;j++) {if(parts[j]=="ro")ro++; if(parts[j]=="rw")rw++}
        mode="unknown"
        if(ro==1 && rw==0)mode="ro"
        if(rw==1 && ro==0)mode="rw"
        scope=(mp[sel]=="/"?"root":(mp[sel]==t?"direct":"parent"))
        printf "%s_fstype=%s\n%s_mount_mode=%s\n%s_mount_scope=%s\n",k,kind,k,mode,k,scope
      }
      {count++; mp[count]=$2; fs[count]=$3; opts[count]=$4}
      END {
        emit("/etc","etc")
        emit("/etc/init.d","init")
        emit("/etc/rc.d","rc")
        for(i=1;i<=2;i++) {
          k=i==1?"init":"rc"
          same=chosen[k]==0 || chosen["etc"]==0?"unknown":(chosen[k]==chosen["etc"]?"yes":"no")
          printf "%s_shares_etc_mount=%s\n",k,same
        }
      }
    ' /proc/mounts'''
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        awk,
        'printf "END|'+PROTOCOL+'\n"',
    ]
    script='\n'.join(lines)
    assert len(script.encode())<8500
    return script


def parse(raw:str)->dict[str,str]:
    if not isinstance(raw,str) or len(raw)>920:
        raise SafetyError('F12: неверный объём ответных признаков; без изменений.')
    lines=raw.splitlines()
    if len(lines)!=len(FIELDS)+1 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('F12: неполные системные признаки; без изменений.')
    facts={}
    for key, line in zip(FIELDS,lines[:-1]):
        prefix=key+'='
        if not line.startswith(prefix) or line[len(prefix):] not in ALLOWED[key]:
            raise SafetyError('F12: неожиданные или приватные сведения; без изменений.')
        facts[key]=line[len(prefix):]
    return facts


def classify(f:dict[str,str])->str:
    if any(v=='unknown' for v in f.values()):
        return 'ETC_BACKING_UNKNOWN_STOP'
    if any(f[k]=='ro' for k in ('etc_mount_mode','init_mount_mode','rc_mount_mode')):
        return 'ETC_BOOT_PATH_READONLY_STOP'
    if any(f[k] in {'ramfs','tmpfs'} for k in ('etc_fstype','init_fstype','rc_fstype')):
        return 'ETC_RAM_BACKED_RC_NOT_PERSISTENT'
    if any(f[k] in {'other','rootfs','squashfs'} for k in ('etc_fstype','init_fstype','rc_fstype')):
        return 'ETC_BACKING_UNSUITABLE_OR_UNPROVEN_STOP'
    if f['init_shares_etc_mount']!='yes' or f['rc_shares_etc_mount']!='yes':
        return 'ETC_SPLIT_MOUNT_REQUIRES_MORE_EVIDENCE'
    return 'ETC_RW_STATIC_CANDIDATE_NOT_REBOOT_PROOF'


def _f11_equivalent(fstype:str)->str:
    return fstype if fstype in {'tmpfs','overlay','ubifs','squashfs'} else 'other'


def compare_f11(facts:dict[str,str], parent:dict[str,str]):
    # F11 & F12 can be different snapshots: discrepancies fail closed.
    for k in ('init','rc'):
        for suffix in ('mount_mode','mount_scope'):
            if facts[f'{k}_{suffix}']!=parent[f'{k}_{suffix}']:
                raise SafetyError('F12: изменились условия монтирования между проверками; без изменений.')
        if _f11_equivalent(facts[k+'_fstype'])!=parent[k+'_fstype']:
            raise SafetyError('F12: источник файловой системы изменился; без изменений.')


@dataclass(frozen=True)
class Report:
    facts:dict[str,str]
    f11_state:str
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 /etc mount detail (read only)',
            'protocol='+PROTOCOL,
            'state='+classify(self.facts),
            'f11_state='+self.f11_state,
            'current_v11_trial=ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED',
            *(k+'='+self.facts[k] for k in FIELDS),
            'raw_mount_paths_exported=NO',
            'current_write_access_is_persistence_proof=NO',
            'reboot_persistence=NOT_PROVEN',
            'autostart_registration=NOT_PROVEN',
            'independent_rollback=NOT_PROVEN',
            'actual_ubifs_footprint=NOT_PROVEN',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'private_contents_exported=NO',''))


def inspect(session):
    parent=f11.inspect(session)
    state=f11.classify(parent.facts)
    if state!='BOOT_PATH_CURRENTLY_RW_PERSISTENCE_NOT_PROVEN':
        raise SafetyError('F12: F11 не подтвердил исходные условия; без изменений.')
    try:
        code,stdout,stderr=session.run(command(),timeout=30,limit=1100)
    except Exception:
        raise SafetyError('F12: сбой безопасного чтения системных признаков; без изменений.') from None
    if code!=0 or stderr.strip():
        raise SafetyError('F12: неполный ответ роутера; без изменений.')
    facts=parse(stdout)
    compare_f11(facts,parent.facts)
    return Report(facts,state)
