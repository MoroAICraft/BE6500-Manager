"""F11: read-only classification of the live filesystem backing candidate RC paths.

Does not try to write (even a marker), register services, change locale or
infer reboot persistence from current mount options. Emits only enumerated
facts, not raw mount sources, upperdir paths, config or personal data.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_service_topology_f10 as f10

PROTOCOL = 'BE6500_RUEN_V11_RC_BACKING_F11'
FIELDS = (
    'etc_path_symlink', 'init_dir_symlink', 'rc_dir_symlink',
    'init_dir_present', 'rc_dir_present',
    'init_fstype', 'init_mount_mode', 'init_mount_scope',
    'rc_fstype', 'rc_mount_mode', 'rc_mount_scope',
)
ALLOWED = {
    'etc_path_symlink': {'yes','no'},
    'init_dir_symlink': {'yes','no'},
    'rc_dir_symlink': {'yes','no'},
    'init_dir_present': {'yes','no'},
    'rc_dir_present': {'yes','no'},
    'init_fstype': {'overlay','ubifs','squashfs','tmpfs','other','unknown'},
    'rc_fstype': {'overlay','ubifs','squashfs','tmpfs','other','unknown'},
    'init_mount_mode': {'ro','rw','unknown'},
    'rc_mount_mode': {'ro','rw','unknown'},
    'init_mount_scope': {'root','direct','parent','unknown'},
    'rc_mount_scope': {'root','direct','parent','unknown'},
}


def command()->str:
    # The only filesystem table read is /proc/mounts; no config contents.
    # Resolve longest mount-point prefix, never infer future persistence.
    # Duplicate equally covering mountpoints are treated as unknown.
    awk = r'''awk -v target="$target" '
      function covers(t,m) { return m=="/" || t==m || index(t,m"/")==1 }
      {
        mp=$2
        if (covers(target,mp)) {
          n=length(mp)
          if (n>best) {best=n; count=1; path=mp; kind=$3; options=$4}
          else if (n==best) count++
        }
      }
      END {
        if (count!=1) {print "unknown unknown unknown"; exit}
        if (kind!="overlay" && kind!="ubifs" && kind!="squashfs" && kind!="tmpfs") kind="other"
        mode="unknown"; ro=0; rw=0
        n=split(options, opt, ",")
        for (i=1;i<=n;i++) {if(opt[i]=="ro") ro++; if(opt[i]=="rw") rw++}
        if(ro==1 && rw==0)mode="ro"
        if(rw==1 && ro==0)mode="rw"
        scope=path=="/"?"root":(path==target?"direct":"parent")
        print kind,mode,scope
      }
    ' /proc/mounts'''
    lines = [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        'for item in /etc /etc/init.d /etc/rc.d; do',
        '  case "$item" in /etc) key=etc_path;; /etc/init.d) key=init_dir;; /etc/rc.d) key=rc_dir;; esac',
        '  if [ -L "$item" ]; then val=yes; else val=no; fi',
        '  printf "%s_symlink=%s\\n" "$key" "$val"',
        'done',
        'for item in /etc/init.d /etc/rc.d; do',
        '  case "$item" in /etc/init.d) key=init;; /etc/rc.d) key=rc;; esac',
        '  if [ -d "$item" ]; then val=yes; else val=no; fi',
        '  printf "%s_dir_present=%s\\n" "$key" "$val"',
        'done',
        'for target in /etc/init.d /etc/rc.d; do',
        '  case "$target" in /etc/init.d) key=init;; /etc/rc.d) key=rc;; esac',
        '  info=$('+awk+') || exit 13',
        '  set -- $info',
        '  [ "$#" -eq 3 ] || exit 14',
        '  printf "%s_fstype=%s\\n" "$key" "$1"',
        '  printf "%s_mount_mode=%s\\n" "$key" "$2"',
        '  printf "%s_mount_scope=%s\\n" "$key" "$3"',
        'done',
        'printf "END|'+PROTOCOL+'\\n"',
    ]
    # The loops print all fields in their prescribed order.
    script='\n'.join(lines)
    assert len(script.encode('utf8'))<8500
    return script


def parse(raw:str)->dict[str,str]:
    if not isinstance(raw,str) or len(raw)>840:
        raise SafetyError('F11: неподтверждённый размер ответа; без изменений.')
    lines=raw.splitlines()
    if len(lines)!=len(FIELDS)+1 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('F11: неполный отчёт о /etc; без изменений.')
    result={}
    for key,line in zip(FIELDS,lines[:-1]):
        prefix=key+'='
        if not line.startswith(prefix) or line[len(prefix):] not in ALLOWED[key]:
            raise SafetyError('F11: посторонние данные или некорректные признаки; без изменений.')
        result[key]=line[len(prefix):]
    return result


def classify(f:dict[str,str])->str:
    if any(f[x]!='no' for x in ('etc_path_symlink','init_dir_symlink','rc_dir_symlink')):
        return 'STOP_SYMLINKED_BOOT_PATH'
    if f['init_dir_present']!='yes' or f['rc_dir_present']!='yes':
        return 'STOP_MISSING_BOOT_DIRECTORY'
    if f['init_mount_mode']=='ro' or f['rc_mount_mode']=='ro':
        return 'BOOT_PATH_CURRENTLY_READONLY_NOT_INSTALLABLE'
    if any(f[x]=='unknown' for x in ('init_fstype','rc_fstype','init_mount_mode','rc_mount_mode',
                                     'init_mount_scope','rc_mount_scope')):
        return 'BOOT_PATH_BACKING_UNKNOWN_STOP'
    if f['init_fstype']=='tmpfs' or f['rc_fstype']=='tmpfs':
        return 'BOOT_PATH_TMPFS_NOT_PERSISTENT_CANDIDATE'
    if f['init_fstype']=='squashfs' or f['rc_fstype']=='squashfs':
        return 'BOOT_PATH_SQUASHFS_UNPROVEN_STOP'
    return 'BOOT_PATH_CURRENTLY_RW_PERSISTENCE_NOT_PROVEN'


@dataclass(frozen=True)
class Report:
    facts:dict[str,str]
    root_kind:str
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 RC mount backing (read only)',
            'protocol='+PROTOCOL,
            'state='+classify(self.facts),
            'current_v11_trial=ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED',
            'f10_dedicated_service_name=free',
            'f10_root_mount_kind='+self.root_kind,
            *(k+'='+self.facts[k] for k in FIELDS),
            'mount_observation=LIVE_SNAPSHOT_ONLY',
            'etc_writable_from_f10_is_persistence_proof=NO',
            'boot_autostart_registration=NOT_PROVEN',
            'data_ready_at_boot=NOT_PROVEN',
            'luci_ready_at_boot=NOT_PROVEN',
            'independent_restore_to_chinese=NOT_PROVEN',
            'failure_recovery=NOT_PROVEN',
            'rootfs_actual_persistence=NOT_PROVEN',
            'ubifs_actual_footprint=NOT_PROVEN',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'private_contents_exported=NO',''))


def inspect(session):
    parent=f10.inspect(session)
    if parent.facts.get('dedicated_init_name')!='free' or parent.facts.get('dedicated_rc_entries')!='none' or \
       parent.facts.get('procd_runtime')!='yes' or parent.facts.get('rc_common_now')!='yes':
        raise SafetyError('F11: предыдущая проверка отдельной службы не подтверждена; без изменений.')
    try:
        code,out,err=session.run(command(),timeout=30,limit=1024)
    except Exception:
        raise SafetyError('F11: не удалось прочесть признаки файловой системы; без изменений.') from None
    if code!=0 or err.strip():
        raise SafetyError('F11: неполная диагностика файловой системы; без изменений.')
    return Report(parse(out), parent.facts['root_mount_kind'])
