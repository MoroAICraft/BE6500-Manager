"""F9: bounded read-only evidence about actual boot dependency structure.

This inspection does not run boot scripts, does not inspect secrets or export
script text, never adds a hook and never claims to observe a future reboot.
A keyword/rc order is *only static evidence*, not an execution guarantee.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_state_probe as v11_state
from . import ruen_persistent_readiness as f2
from . import ruen_permanent_budget_f4 as f4

PROTOCOL='BE6500_RUEN_V11_REAL_BOOT_EVIDENCE_F9'
FIELDS=('pid1_kind','preinit_entry','mount_root_executable','preinit_mount_root_reference',
        'rc_common_readable','boot_service_executable','firewall_service_executable',
        'data_volume_now','init_script_relations')
ALLOWED={
    'pid1_kind':{'procd','init','other','unknown'},
    'preinit_entry':{'present','absent','unknown'},
    'mount_root_executable':{'yes','no'},
    'preinit_mount_root_reference':{'present','absent','unknown'},
    'rc_common_readable':{'yes','no'},
    'boot_service_executable':{'yes','no'},
    'firewall_service_executable':{'yes','no'},
    'data_volume_now':{'ubi_rw','unknown'},
    'init_script_relations':{'static_only'},
}


def command()->str:
    # Check fixed public boot paths only. No glob walks under /data, no raw data.
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        'pid=unknown',
        'if [ -r /proc/1/comm ]; then',
        '  one=$(cat /proc/1/comm 2>/dev/null) || one=""',
        '  case "$one" in procd|init) pid="$one";; "") pid=unknown;; *) pid=other;; esac',
        'fi',
        'printf "pid1_kind=%s\\n" "$pid"',
        'pre=absent',
        'if [ -L /etc/preinit ]; then pre=unknown; elif [ -f /etc/preinit ] && [ -r /etc/preinit ]; then pre=present; elif [ -e /etc/preinit ]; then pre=unknown; fi',
        'printf "preinit_entry=%s\\n" "$pre"',
        'if [ -x /sbin/mount_root ] && [ ! -L /sbin/mount_root ]; then mr=yes; else mr=no; fi',
        'printf "mount_root_executable=%s\\n" "$mr"',
        'ref=unknown',
        # This stock OpenWrt path is deliberately exact. Absence is not proof
        # of incorrect boot order; another preinit arrangement may be used.
        'if [ -f /lib/preinit/80_mount_root ] && [ ! -L /lib/preinit/80_mount_root ] && [ -r /lib/preinit/80_mount_root ]; then',
        '  if grep -q mount_root /lib/preinit/80_mount_root 2>/dev/null; then ref=present; else ref=absent; fi',
        'fi',
        'printf "preinit_mount_root_reference=%s\\n" "$ref"',
        'if [ -r /etc/rc.common ]; then echo rc_common_readable=yes; else echo rc_common_readable=no; fi',
        'if [ -x /etc/init.d/boot ]; then echo boot_service_executable=yes; else echo boot_service_executable=no; fi',
        'if [ -x /etc/init.d/firewall ]; then echo firewall_service_executable=yes; else echo firewall_service_executable=no; fi',
        'data=unknown',
        '''if awk '$2=="/data" {n++; if (($1=="ubi1_1" || $1=="ubi1:cfg" || $1=="/dev/ubi1_1") && $3=="ubifs" && $4 ~ /(^|,)rw(,|$)/) ok++} END {exit !(n==1 && ok==1)}' /proc/mounts; then data=ubi_rw; fi''',
        'printf "data_volume_now=%s\\n" "$data"',
        'printf "init_script_relations=static_only\\n"',
        f'printf "END|{PROTOCOL}\\n"',
    ]
    script='\n'.join(lines)
    if len(script.encode())>8500:raise AssertionError('F9 read-only command too large')
    return script


def parse(raw:str)->dict[str,str]:
    if not isinstance(raw,str) or len(raw)>650:
        raise SafetyError('F9: неверный размер ответа; без изменений.')
    lines=raw.splitlines()
    if len(lines)!=len(FIELDS)+1 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('F9: неполный ответ о запуске; без изменений.')
    flags={}
    for key,line in zip(FIELDS,lines[:-1]):
        prefix=key+'='
        if not line.startswith(prefix) or line[len(prefix):] not in ALLOWED[key]:
            raise SafetyError('F9: неподтверждённые поля загрузки; без изменений.')
        flags[key]=line[len(prefix):]
    return flags


def _guard_v11(live):
    flags=live.flags
    if any(flags.get('mount_'+k)!='ours' for k in ('i18n','inc','index','apindex','wifi')) or \
       flags.get('owner')!='ours' or flags.get('tmpfs')!='yes' or \
       flags.get('other_luci_mounts')!='no' or flags.get('shared_9ac_mountpoints')!='yes':
        raise SafetyError('F9: работающая v11 не подтверждена. Никаких изменений.')


@dataclass(frozen=True)
class Report:
    facts:dict[str,str]
    boot_link:str
    boot_order:str
    ssh_hook:str
    def text(self,lang='ru'):
        # A snapshot and static preinit scripts are NOT runtime boot evidence.
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 boot dependencies (read only)',
            'protocol='+PROTOCOL,
            'state=REAL_DEVICE_STATIC_BOOT_EVIDENCE_ONLY',
            'current_v11_trial=ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED',
            *(k+'='+self.facts[k] for k in FIELDS),
            'firewall_symlink_target='+self.boot_link,
            'boot_rc_order='+self.boot_order,
            'ssh_hook_reference='+self.ssh_hook,
            'data_ready_at_firewall_boot=NOT_PROVEN',
            'luci_ready_at_firewall_boot=NOT_PROVEN',
            'future_boot_behavior=NOT_PROVEN',
            'boot_failure_recovery=NOT_PROVEN',
            'independent_rollback=NOT_PROVEN',
            'ubifs_actual_footprint=NOT_PROVEN',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'private_contents_exported=NO',''))


def inspect(session):
    live=v11_state.inspect(session)
    _guard_v11(live)
    ready=f2.inspect(session)
    if ready.flags['root']!='yes' or ready.flags['data_volume']!='ubi_rw' or \
       ready.flags['ssh_hook_reference']!='known':
        raise SafetyError('F9: /data, root или независимый SSH не подтверждены.')
    try:
        code,out,err=session.run(f4.boot_command(),timeout=30,limit=384)
    except Exception:
        raise SafetyError('F9: не удалось прочесть регистрацию сервисов.') from None
    if code!=0 or err.strip():raise SafetyError('F9: регистрация сервисов неполная; без изменений.')
    link,order=f4.parse_boot(out)
    if link!='expected' or order!='boot_before_firewall':
        raise SafetyError('F9: порядок регистрации сервисов изменился; без изменений.')
    try:
        code,out,err=session.run(command(),timeout=30,limit=768)
    except Exception:
        raise SafetyError('F9: чтение условий загрузки не завершено; без изменений.') from None
    if code!=0 or err.strip():raise SafetyError('F9: неполные данные о запуске; без изменений.')
    facts=parse(out)
    if facts['data_volume_now']!='ubi_rw' or facts['firewall_service_executable']!='yes':
        raise SafetyError('F9: текущие условия загрузки изменились; без изменений.')
    return Report(facts,link,order,ready.flags['ssh_hook_reference'])
