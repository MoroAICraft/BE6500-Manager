"""F4: verified local file footprint and read-only boot-registration metadata.

NEVER installs, authorizes, mounts, writes, or assumes a future boot result.
All file bytes are read locally from the existing private archive and never
sent to the router or included in the status report.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v10_rebase, ruen_permanent_plan, ruen_persistent_detail_f3 as f3
from .ruen_originals_backup import TARGETS
from .ruen_screen_backup_9ad import TARGETS as SCREENS

PROTOCOL = 'BE6500_RUEN_PERMANENT_FOOTPRINT_F4'
BOOT_PROTO = 'BE6500_RUEN_BOOT_REGISTRATION_F4'
# Conservative PLANNING allowances, not established future consumption.
METADATA_JOURNAL_ALLOWANCE = 512 * 1024
UNALLOCATED_SAFETY_RESERVE = 1024 * 1024
MAX_PAYLOAD = 1_300_000
MAX_ORIGINALS = sum(x[3] for x in TARGETS) + sum(x[2] for x in SCREENS)


def boot_command():
    # No init script contents, client settings, private paths, or raw symlink
    # names in stdout; tests must enforce exact restricted categories.
    lines = [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        "awk '$2==\"/data\" {n++; if (($1==\"ubi1_1\" || $1==\"ubi1:cfg\" || $1==\"/dev/ubi1_1\") && $3==\"ubifs\" && $4 ~ /(^|,)rw(,|$)/) ok++} END {exit !(n==1 && ok==1)}' /proc/mounts || exit 13",
        'fw_count=0; fw_priority=unknown; link=unknown',
        'for x in /etc/rc.d/S[0-9][0-9]firewall; do',
        '  if [ -e "$x" ] || [ -L "$x" ]; then',
        '    fw_count=$((fw_count + 1))',
        '    if [ -L "$x" ] && [ -x "$x" ]; then',
        '      base=${x##*/}; fw_priority=${base#S}; fw_priority=${fw_priority%firewall}',
        '      if command -v readlink >/dev/null 2>&1; then',
        '        target=$(readlink "$x" 2>/dev/null) || target=""',
        '        case "$target" in ../init.d/firewall|/etc/init.d/firewall) link=expected;; *) link=other;; esac',
        '      fi',
        '    else link=other; fi',
        '  fi',
        'done',
        '[ "$fw_count" -eq 1 ] || { link=other; fw_priority=unknown; }',
        'boot_count=0; boot_priority=unknown',
        'for x in /etc/rc.d/S[0-9][0-9]boot; do',
        '  if [ -e "$x" ] || [ -L "$x" ]; then',
        '    boot_count=$((boot_count + 1))',
        '    if [ -L "$x" ] && [ -x "$x" ]; then',
        '      base=${x##*/}; boot_priority=${base#S}; boot_priority=${boot_priority%boot}',
        '    fi',
        '  fi',
        'done',
        '[ "$boot_count" -eq 1 ] || boot_priority=unknown',
        'order=unknown',
        'if [ "$fw_priority" != unknown ] && [ "$boot_priority" != unknown ]; then',
        '  if [ "$boot_priority" -lt "$fw_priority" ]; then order=boot_before_firewall; else order=not_before; fi',
        'fi',
        'printf "firewall_target=%s\\n" "$link"',
        'printf "boot_rc_order=%s\\n" "$order"',
        'printf "actual_boot_behavior=NOT_PROVEN\\n"',
        f'printf "END|{BOOT_PROTO}\\n"',
    ]
    cmd='\n'.join(lines)
    if len(cmd.encode('utf-8')) > 8500:
        raise AssertionError('F4 read-only command too long')
    return cmd


def parse_boot(raw):
    if not isinstance(raw,str) or len(raw)>256:
        raise SafetyError('F4: недопустимый ответ о запуске. Изменений нет.')
    lines=raw.splitlines()
    if (len(lines)!=4 or lines[-1] != 'END|'+BOOT_PROTO or
        lines[2] != 'actual_boot_behavior=NOT_PROVEN' or
        not lines[0].startswith('firewall_target=') or
        not lines[1].startswith('boot_rc_order=')):
        raise SafetyError('F4: неизвестная структура ответа о запуске. Изменений нет.')
    fw=lines[0].split('=',1)[1]
    order=lines[1].split('=',1)[1]
    if fw not in ('expected','other','unknown') or order not in ('boot_before_firewall','not_before','unknown'):
        raise SafetyError('F4: недопустимые значения ответа о запуске. Изменений нет.')
    return fw,order


def _source_bytes(m,n,plan):
    plans={f.key:f for f in plan.files}
    if len(plans)!=8 or set(plans)!={x[0] for x in TARGETS}|{x[0] for x in SCREENS}:
        raise SafetyError('F4: несоответствие проверенного плана файлов.')
    out=0
    for key,path,_,_ in TARGETS:
        item=m['files'][key]
        if item['source_path']!=path:raise SafetyError('F4: неверный путь оригинала.')
        if plans[key].source_sha256 is None:
            if item.get('present') is not False or item.get('meta') is not None:raise SafetyError('F4: несоответствие отсутствующего оригинала.')
        else:
            meta=item['meta']
            if plans[key].source_sha256!=meta['sha256'] or type(meta['size']) is not int or meta['size']<=0:
                raise SafetyError('F4: размер или хеш оригинала не подтверждён.')
            out+=meta['size']
    for key,path,_ in SCREENS:
        meta=n['files'][key]
        if meta['path']!=path or plans[key].source_sha256!=meta['sha256'] or type(meta['size']) is not int or meta['size']<=0:
            raise SafetyError('F4: размер или хеш экрана не подтверждён.')
        out+=meta['size']
    if not 0<out<=MAX_ORIGINALS:
        raise SafetyError('F4: неподтверждённый размер исходных файлов.')
    return out


def _kib(n):return (n+1023)//1024


@dataclass(frozen=True)
class Report:
    payload_bytes:int
    source_bytes:int
    free_kib:int|None
    firewall_target:str
    boot_rc_order:str
    payload_set_sha256:str
    def text(self,lang='ru'):
        logical = 2*self.payload_bytes+self.source_bytes+METADATA_JOURNAL_ALLOWANCE
        planning = logical+UNALLOCATED_SAFETY_RESERVE
        comparison = ('UNKNOWN' if self.free_kib is None else
                      'WITHIN_PLANNING_MODEL' if planning<=self.free_kib*1024 else
                      'EXCEEDS_PLANNING_MODEL')
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN persistent space and boot review (read only)',
            'protocol='+PROTOCOL,
            'state=OFFLINE_AND_READONLY_REVIEW_NO_INSTALL_APPROVAL',
            'project_archives=5_VERIFIED',
            'payload_set_sha256='+self.payload_set_sha256,
            'payload_exact_bytes='+str(self.payload_bytes),
            'baseline_template_bytes='+str(self.source_bytes),
            'two_payload_copies_bytes='+str(2*self.payload_bytes),
            'planning_journal_allowance_bytes='+str(METADATA_JOURNAL_ALLOWANCE),
            'planning_spare_bytes='+str(UNALLOCATED_SAFETY_RESERVE),
            'planning_logical_kib='+str(_kib(logical)),
            'planning_required_kib='+str(_kib(planning)),
            'data_free_kib='+('unknown' if self.free_kib is None else str(self.free_kib)),
            'space_comparison='+comparison,
            'planning_budget_is_actual_install_size=NO',
            'flash_overhead_verified=NO',
            'firewall_symlink_target='+self.firewall_target,
            'boot_rc_order='+self.boot_rc_order,
            'data_ready_at_firewall_boot=NOT_PROVEN',
            'future_boot_behavior=NOT_PROVEN',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'private_contents_exported=NO',''))


def inspect(session,project):
    # Strictly verify all private input first. Never export any raw bytes.
    try:
        p,m,n,payload=ruen_v10_rebase.prepare_project(project)
        plan=ruen_permanent_plan.prepare_from_verified(p,m,n,payload)
        ruen_permanent_plan.verify_payload(plan,payload)
        count=sum(len(b) for b in payload.values())
        if not 0<count<=MAX_PAYLOAD:raise SafetyError('F4: неверный объём полезной нагрузки.')
        originals=_source_bytes(m,n,plan)
    except SafetyError:raise
    except (KeyError,TypeError,ValueError,AttributeError,IndexError):
        raise SafetyError('F4: невозможно подтвердить состав файлов. Установка не разрешена.') from None
    detail=f3.inspect(session)
    if detail.readiness.flags['data_volume']!='ubi_rw':
        raise SafetyError('F4: /data не подтверждён. Изменений нет.')
    try:
        rc,out,err=session.run(boot_command(),timeout=30,limit=384)
    except Exception:
        raise SafetyError('F4: чтение регистрации автозапуска не завершилось. Изменений нет.') from None
    if rc!=0 or err.strip():
        raise SafetyError('F4: неполный ответ регистрации автозапуска. Изменений нет.')
    fw,order=parse_boot(out)
    free=None if detail.free=='unknown' else int(detail.free)
    return Report(count,originals,free,fw,order,plan.payload_set_sha256)
