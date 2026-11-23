"""F8 offline-only recovery / boot gate state-machine rehearsal for nine v11 files.

This is an EXPERIMENT on synthetic bytes in Python memory. It NEVER touches a
router, UCI, SSH, firewall, filesystems or personal project archives. The
function is deliberately not an installer and cannot certify real boot order.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256

PROTOCOL = 'BE6500_RUEN_V11_BOOT_RECOVERY_LAB_F8'
KEYS = ('ru','en','gjs','sysinfo','sysinfo_ap','index','apindex','wifi','dualwan')
EXPECTED = {k:sha256(('SYNTHETIC_F8_'+k).encode('ascii')).hexdigest() for k in KEYS}
OWNER = 'F8_SYNTHETIC_ONLY'

@dataclass(frozen=True)
class State:
    owner:str=OWNER
    phase:str='EMPTY'
    # Immutable representation of synthetic bytes: pairs of key, SHA-256.
    files:tuple[tuple[str,str], ...]=()
    slot_verified:bool=False
    commit_record:bool=False
    data_ready:bool=False
    boot_hook_order_proven:bool=False
    independent_recovery_proven:bool=False
    fallback_to_zh_cn_proven:bool=False
    ssh_independent:bool=True
    other_mounts:bool=False
    intended_language:str='en'


def stage(state:State,number:int)->State:
    """Model a copy interrupted immediately after file `number`.

    The model can stage only once. No resume or automatic retry is possible.
    """
    if state.phase!='EMPTY' or state.files or not 0<=number<=len(KEYS):
        raise ValueError('unsafe or repeated synthetic stage')
    return State(phase='PARTIAL' if number<len(KEYS) else 'COPIED',
                 files=tuple((k,EXPECTED[k]) for k in KEYS[:number]))


def commit(state:State)->State:
    """Synthetic commit allowed only after exact complete verification."""
    if state.owner!=OWNER or state.phase!='COPIED' or dict(state.files)!=EXPECTED or len(state.files)!=len(KEYS):
        raise ValueError('synthetic verification failed')
    return State(phase='COMMITTED',files=state.files,slot_verified=True,
                 commit_record=True)


def boot(state:State)->str:
    """Return a hypothetical safe result only with *all* explicit guarantees.

    `REFUSE_NOT_PROVEN` deliberately does not claim real-world Chinese fallback:
    the actual router cannot be assumed to have an independent rescue path.
    """
    if state.owner!=OWNER or state.phase!='COMMITTED' or not state.commit_record:
        return 'REFUSE_NOT_PROVEN'
    if len(state.files)!=len(KEYS) or dict(state.files)!=EXPECTED or not state.slot_verified:
        return 'REFUSE_NOT_PROVEN'
    if (not state.data_ready or not state.boot_hook_order_proven or
        not state.independent_recovery_proven or not state.fallback_to_zh_cn_proven or
        not state.ssh_independent or state.other_mounts):
        return 'REFUSE_NOT_PROVEN'
    if state.intended_language not in ('ru','en'):
        return 'REFUSE_NOT_PROVEN'
    return 'SYNTHETIC_BOOT_ALLOWED'


def rollback(state:State)->str:
    """Return a *decision*, never mutate anything.

    Rollback on any mismatch MUST stop; do not delete unknown files.
    """
    if (state.owner!=OWNER or len(state.files)>len(KEYS) or
        any(k not in EXPECTED or v!=EXPECTED[k] for k,v in state.files) or
        len({k for k,_ in state.files})!=len(state.files) or state.other_mounts):
        return 'REFUSE_FOREIGN_OR_DRIFT'
    if state.phase not in ('PARTIAL','COPIED','COMMITTED'):
        return 'REFUSE_UNEXPECTED_PHASE'
    return 'SYNTHETIC_ROLLBACK_PERMITTED'


class Report:
    def __init__(self,scenarios:int):self.scenarios=scenarios
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — v11 boot and recovery simulation (offline only)',
            'protocol='+PROTOCOL,
            'state=SYNTHETIC_F8_REHEARSAL_COMPLETED_NOT_INSTALLER',
            'payload_files_simulated=9',
            'scenarios_checked='+str(self.scenarios),
            'real_router_files_used=NO',
            'private_project_archive_used=NO',
            'router_contacted=NO',
            'boot_order_real=NOT_PROVEN',
            'boot_failure_recovery_real=NOT_PROVEN',
            'independent_rollback_real=NOT_PROVEN',
            'ubifs_overhead_real=NOT_PROVEN',
            'existing_v11_ram_trial_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'persistent_write_authorized=NO',
            'router_write=NONE',''))


def run():
    # Synthetic 9 file-step interruptions + clean staged/committed states.
    total=0
    for n in range(len(KEYS)):
        s=stage(State(),n)
        assert boot(s)=='REFUSE_NOT_PROVEN'
        assert rollback(s)=='SYNTHETIC_ROLLBACK_PERMITTED'
        total+=1
    copied=stage(State(),len(KEYS))
    assert boot(copied)=='REFUSE_NOT_PROVEN'
    assert rollback(copied)=='SYNTHETIC_ROLLBACK_PERMITTED'
    total+=1
    committed=commit(copied)
    assert boot(committed)=='REFUSE_NOT_PROVEN'
    assert rollback(committed)=='SYNTHETIC_ROLLBACK_PERMITTED'
    total+=1
    # The model allows a successful hypothetical boot ONLY if all separate
    # assurances are true. No real router assurance is inferred from this.
    safe=State(phase='COMMITTED',files=committed.files,slot_verified=True,commit_record=True,
        data_ready=True,boot_hook_order_proven=True,independent_recovery_proven=True,
        fallback_to_zh_cn_proven=True)
    assert boot(safe)=='SYNTHETIC_BOOT_ALLOWED';total+=1
    # Independent guarantees are all mandatory, with no majority-vote bypass.
    for field in ('data_ready','boot_hook_order_proven','independent_recovery_proven',
                  'fallback_to_zh_cn_proven','ssh_independent','slot_verified','commit_record'):
        bad=State(**{**safe.__dict__,field:(False if field!='ssh_independent' else False)})
        assert boot(bad)=='REFUSE_NOT_PROVEN'
        total+=1
    for field,value in (('other_mounts',True),('owner','FOREIGN'),('intended_language','other')):
        bad=State(**{**safe.__dict__,field:value})
        assert boot(bad)=='REFUSE_NOT_PROVEN';total+=1
    # Fallback/rollback must reject unknown or changed files and ownership.
    for changed in (State(phase='COMMITTED',files=(('ru','BAD'),)),
                    State(phase='COMMITTED',owner='FOREIGN',files=committed.files),
                    State(phase='COMMITTED',files=committed.files+(('unknown','BAD'),)),
                    State(phase='COMMITTED',files=committed.files,other_mounts=True)):
        assert rollback(changed)=='REFUSE_FOREIGN_OR_DRIFT';total+=1
    # No implicit resume from an interrupted step.
    try:stage(stage(State(),1),2)
    except ValueError:total+=1
    else:raise AssertionError('automatic retry incorrectly accepted')
    return Report(total)
