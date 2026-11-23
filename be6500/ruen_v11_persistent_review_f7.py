"""F7: exact verified *v11* payload footprint + bounded read-only boot facts.

No installer or recovery operation is exposed here. A read-only snapshot of a
running system CANNOT demonstrate future boot ordering or rollback reliability.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_rebase as v11
from . import ruen_permanent_plan as f1
from . import ruen_permanent_budget_f4 as f4
from . import ruen_persistent_detail_f3 as f3
from . import ruen_v11_state_probe as state11

PROTOCOL = 'BE6500_RUEN_V11_PERSISTENT_REVIEW_F7'
# A planning margin, not a promise of UBIFS write atomicity or capacity.
JOURNAL_ALLOWANCE = 512 * 1024
SAFETY_RESERVE = 1024 * 1024
# Already read and pinned from Stage8: actual stock dual-wan.htm size.
DUALWAN_STOCK_BYTES = 10349
# This identifier is the owner-approved v11 set, not a secret, nor a router SN.
APPROVED_V11_DIGEST = '447fd755a94b4bd6499320881792fadfe94eaef83a4f64cd9689946a8acdad17'


def _ceil_kib(n):return (n+1023)//1024


def _local_footprint(project):
    """Fails offline before router I/O if any private archive is unverified."""
    try:
        baseline, original, screens, payload = v11.prepare_project(project)
        if set(payload)!=set(v11.MAX_SIZE) or len(payload)!=9:
            raise SafetyError('F7: неполный состав файлов v11.')
        if any(type(b) is not bytes or not 0<len(b)<=v11.MAX_SIZE[k] for k,b in payload.items()):
            raise SafetyError('F7: файл v11 не соответствует лимиту.')
        digest=v11.Receipt(payload).digest
        if digest != APPROVED_V11_DIGEST:
            raise SafetyError('F7: несоответствие утверждённой v11. Установка запрещена.')
        v10_keys=set(f1.MAX_SIZE)
        if v10_keys!=set(payload)-{'dualwan'}:
            raise SafetyError('F7: состав файлов v11 изменился.')
        # Use exact original metadata and integrity gate from F1. Dual-WAN is
        # checked separately against its approved Stage8 baseline above.
        v10_subset={k:payload[k] for k in f1.MAX_SIZE}
        plan=f1.prepare_from_verified(baseline,original,screens,v10_subset)
        f1.verify_payload(plan,v10_subset)
        baseline_bytes=f4._source_bytes(original,screens,plan)+DUALWAN_STOCK_BYTES
        payload_bytes=sum(map(len,payload.values()))
        if payload_bytes<=0 or payload_bytes>sum(v11.MAX_SIZE.values()):
            raise SafetyError('F7: превышен максимальный объём v11.')
        return payload_bytes,baseline_bytes,digest
    except SafetyError:raise
    except (KeyError,TypeError,ValueError,AttributeError,IndexError,OverflowError):
        raise SafetyError('F7: состав или метаданные исходных архивов не подтверждены.') from None


def _validate_live_state(report):
    f=report.flags
    fields=('i18n','inc','index','apindex','wifi')
    if (f['tmpfs']!='yes' or f['owner']!='ours'
            or any(f['mount_'+x]!='ours' for x in fields)
            or f['other_luci_mounts']!='no'
            or f['shared_9ac_mountpoints']!='yes'
            or f['required_tools']!='yes'
            or f['language'] not in ('zh_cn','other')):
        raise SafetyError('F7: рабочая v11 не подтверждена; изменение состояния запрещено.')


@dataclass(frozen=True)
class Report:
    payload_bytes:int
    baseline_bytes:int
    free_kib:int|None
    boot_link:str
    boot_order:str
    current_lang:str
    digest:str
    def text(self,lang='ru'):
        # Double-buffered persistent payload + baseline recovery templates;
        # includes conservative user-space metadata and safety margins.
        # Excludes filesystem journal/erase-block overhead not measurable here.
        copies=2*self.payload_bytes
        need=copies+self.baseline_bytes+JOURNAL_ALLOWANCE+SAFETY_RESERVE
        comparison=('UNKNOWN' if self.free_kib is None else
                    'WITHIN_LOGICAL_PLANNING_MODEL' if self.free_kib*1024>=need else
                    'BELOW_LOGICAL_PLANNING_MODEL')
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 permanent installation feasibility (read only)',
            'protocol='+PROTOCOL,
            'state=V11_EXACT_FOOTPRINT_REVIEW_ONLY',
            'current_v11_trial=ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED',
            'language='+self.current_lang,
            'project_archives=5_VERIFIED',
            'bound_payload_set_sha256='+self.digest,
            'payload_files=9',
            'payload_exact_bytes='+str(self.payload_bytes),
            'baseline_templates_bytes='+str(self.baseline_bytes),
            'two_payload_copies_bytes='+str(copies),
            'planning_journal_allowance_bytes='+str(JOURNAL_ALLOWANCE),
            'planning_spare_bytes='+str(SAFETY_RESERVE),
            'planning_required_kib='+str(_ceil_kib(need)),
            'data_free_kib='+('unknown' if self.free_kib is None else str(self.free_kib)),
            'space_comparison='+comparison,
            'flash_overhead_verified=NO',
            'real_install_size_verified=NO',
            'firewall_symlink_target='+self.boot_link,
            'boot_rc_order='+self.boot_order,
            'data_ready_at_firewall_boot=NOT_PROVEN',
            'future_boot_behavior=NOT_PROVEN',
            'boot_failure_recovery=NOT_PROVEN',
            'independent_rollback=NOT_PROVEN',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'temporary_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'private_contents_exported=NO', ''
        ))


def inspect(session,project):
    payload_bytes,baseline_bytes,digest=_local_footprint(project)
    live=state11.inspect(session)
    _validate_live_state(live)
    detail=f3.inspect(session)
    if detail.readiness.flags['data_volume']!='ubi_rw':
        raise SafetyError('F7: действительный раздел /data не подтверждён.')
    if detail.readiness.flags['ssh_hook_reference']!='known':
        raise SafetyError('F7: механизм SSH нельзя считать независимым без проверки.')
    try:
        rc,out,err=session.run(f4.boot_command(),timeout=30,limit=384)
    except Exception:
        raise SafetyError('F7: проверка регистрации загрузки не завершилась.') from None
    if rc!=0 or err.strip():
        raise SafetyError('F7: неполный ответ о порядке запуска.')
    link,order=f4.parse_boot(out)
    free=None if detail.free=='unknown' else int(detail.free)
    return Report(payload_bytes,baseline_bytes,free,link,order,
                  live.flags['language'],digest)
