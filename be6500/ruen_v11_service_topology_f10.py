"""F10: dedicated LuCI locale service *feasibility*, on a running RN02, read-only.

A free name is NOT a boot guarantee or permission to write to /etc. This
only classifies fixed candidate locations, rather than reading any contents
or invoking an init script. v11 remains a volatile trial.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_boot_evidence_f9 as f9

PROTOCOL='BE6500_RUEN_V11_SEPARATE_SERVICE_TOPOLOGY_F10'
FIELDS=('dedicated_init_name','dedicated_rc_entries','root_mount_kind',
        'etc_init_writable_now','procd_runtime','rc_common_now')
ALLOWED={
    'dedicated_init_name':{'free','collision','unknown'},
    'dedicated_rc_entries':{'none','collision','unknown'},
    'root_mount_kind':{'overlay','ubifs','squashfs','other','unknown'},
    'etc_init_writable_now':{'yes','no'},
    'procd_runtime':{'yes','no'},
    'rc_common_now':{'yes','no'},
}


def command()->str:
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        # A candidate service MUST be dedicated; existing SSH firewall include
        # and all existing boot registrations are intentionally untouched.
        'slot=free',
        'if [ -e /etc/init.d/be6500_ruen ] || [ -L /etc/init.d/be6500_ruen ]; then slot=collision; fi',
        'printf "dedicated_init_name=%s\\n" "$slot"',
        'rc=none',
        'for x in /etc/rc.d/S[0-9][0-9]be6500_ruen /etc/rc.d/K[0-9][0-9]be6500_ruen; do',
        '  if [ -e "$x" ] || [ -L "$x" ]; then rc=collision; fi',
        'done',
        'printf "dedicated_rc_entries=%s\\n" "$rc"',
        '''root=$(awk '$2=="/" {n++; k=$3} END{if(n!=1) print "unknown"; else if(k=="overlay"||k=="ubifs"||k=="squashfs") print k; else print "other"}' /proc/mounts) || root=unknown''',
        'case "$root" in overlay|ubifs|squashfs|other|unknown) :;; *) root=unknown;; esac',
        'printf "root_mount_kind=%s\\n" "$root"',
        'if [ -d /etc/init.d ] && [ -w /etc/init.d ]; then echo etc_init_writable_now=yes; else echo etc_init_writable_now=no; fi',
        'if [ -x /sbin/procd ] && [ ! -L /sbin/procd ]; then echo procd_runtime=yes; else echo procd_runtime=no; fi',
        'if [ -r /etc/rc.common ] && [ ! -L /etc/rc.common ]; then echo rc_common_now=yes; else echo rc_common_now=no; fi',
        'printf "END|'+PROTOCOL+'\\n"',
    ]
    script='\n'.join(lines)
    if len(script.encode('utf8'))>8500: raise AssertionError('F10 command too large')
    return script


def parse(raw:str)->dict[str,str]:
    if not isinstance(raw,str) or len(raw)>512:
        raise SafetyError('F10: недопустимая длина отчёта. Никаких изменений.')
    lines=raw.splitlines()
    if len(lines)!=len(FIELDS)+1 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('F10: неполный отчёт об отдельном сервисе. Никаких изменений.')
    result={}
    for key,line in zip(FIELDS,lines[:-1]):
        prefix=key+'='
        if not line.startswith(prefix) or line[len(prefix):] not in ALLOWED[key]:
            raise SafetyError('F10: неподтверждённые значения отчёта. Никаких изменений.')
        result[key]=line[len(prefix):]
    return result


@dataclass(frozen=True)
class Report:
    facts:dict[str,str]
    def text(self,lang='ru'):
        f=self.facts
        decision = ('STOP_NAMED_SERVICE_COLLISION' if f['dedicated_init_name']!='free' or
                    f['dedicated_rc_entries']!='none' else
                    'STATIC_SERVICE_NAME_AVAILABLE_NOT_INSTALLABLE')
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 separate boot service feasibility (read only)',
            'protocol='+PROTOCOL,
            'state='+decision,
            'current_v11_trial=ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED',
            *(k+'='+f[k] for k in FIELDS),
            'candidate_boot_method=SEPARATE_RC_SERVICE_DESIGN_ONLY',
            'existing_ssh_firewall_hook=UNCHANGED',
            'rc_service_persistence=NOT_PROVEN',
            'data_ready_during_rc_start=NOT_PROVEN',
            'luci_ready_during_rc_start=NOT_PROVEN',
            'rc_order_suitable_for_locale=NOT_PROVEN',
            'independent_restore_to_chinese=NOT_PROVEN',
            'recovery_after_boot_failure=NOT_PROVEN',
            'rootfs_actual_persistence=NOT_PROVEN',
            'ubifs_write_overhead=NOT_PROVEN',
            'autostart_registration_authorized=NO',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'private_contents_exported=NO',''))


def inspect(session):
    # F9 checks running v11, root, /data RW, SSH independence, firewall link,
    # and registration order BEFORE this additional fixed read-only snapshot.
    base=f9.inspect(session)
    if (base.boot_link!='expected' or base.boot_order!='boot_before_firewall' or
        base.ssh_hook!='known' or base.facts.get('pid1_kind')!='procd' or
        base.facts.get('data_volume_now')!='ubi_rw'):
        raise SafetyError('F10: исходная проверка F9 не подтверждена; без изменений.')
    try:
        code,out,err=session.run(command(),timeout=30,limit=640)
    except Exception:
        raise SafetyError('F10: не удалось безопасно получить сведения о запуске.') from None
    if code!=0 or err.strip():
        raise SafetyError('F10: неполное чтение сведений о запуске; без изменений.')
    return Report(parse(out))
