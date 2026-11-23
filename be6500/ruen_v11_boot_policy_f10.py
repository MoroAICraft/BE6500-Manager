"""F10 architecture gate: pure offline design review, never an installer.

These gates record the unresolved proof obligations. It would be unsound to
approve writing on a live router from static facts alone. The only shipped
callers use all the real-world unresolved values as False.
"""
from dataclasses import dataclass

REQUIRED=(
    'live_v11_verified','service_name_free','dedicated_hook_isolated',
    'rootfs_persistence_proven','data_ready_at_hook_proven',
    'luci_ready_at_hook_proven','atomic_activation_proven',
    'independent_rollback_proven','failure_recovery_proven',
    'actual_flash_capacity_proven','ssh_independence_proven',
)

@dataclass(frozen=True)
class Gate:
    # False is the safe default for every *real* prerequisite.
    values:tuple[bool,...]=(False,)*len(REQUIRED)

    def __post_init__(self):
        if len(self.values)!=len(REQUIRED) or any(type(v) is not bool for v in self.values):
            raise ValueError('F10: unknown gate field, cannot authorize')

    def readiness(self):
        # A theoretical model result, never installation authorization.
        return ('ALL_HYPOTHETICAL_GATES_TRUE' if all(self.values)
                else 'STOP_UNPROVEN_DEPENDENCIES')

    def missing(self):
        return tuple(k for k,v in zip(REQUIRED,self.values) if not v)


def simulate():
    """Prove no missing required gate can be silently accepted; offline only."""
    scenarios=0
    default=Gate()
    assert default.readiness()=='STOP_UNPROVEN_DEPENDENCIES';scenarios+=1
    base=(True,)*len(REQUIRED)
    assert Gate(base).readiness()=='ALL_HYPOTHETICAL_GATES_TRUE';scenarios+=1
    for n in range(len(REQUIRED)):
        altered=list(base);altered[n]=False
        state=Gate(tuple(altered))
        assert state.readiness()=='STOP_UNPROVEN_DEPENDENCIES'
        assert REQUIRED[n] in state.missing();scenarios+=1
    for invalid in ((),(True,),tuple([True]*len(REQUIRED)+[True]),
                    tuple([True]*(len(REQUIRED)-1)+['yes'])):
        try:Gate(invalid)
        except ValueError:scenarios+=1
        else:raise AssertionError('invalid conditions accepted')
    return scenarios
