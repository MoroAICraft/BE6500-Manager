"""F15: OFFLINE independent recovery path design, never an installer.

Accepts only the canonical F14 categorical receipt and emits a fixed, cautious
recovery-path design. No router I/O and no evidence that recovery works on RN02.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .core import SafetyError
from . import ruen_v11_recovery_gate_f14 as f14

PROTOCOL = 'BE6500_RUEN_V11_INDEPENDENT_RECOVERY_PATHS_F15'
MAX_RECEIPT_BYTES = 4096

# The only acceptable input is F14's canonical, fixed categorical report.
# No user-supplied text is echoed in an error or in the F15 report.
def parse_f14_receipt(raw: bytes) -> None:
    if not isinstance(raw, bytes) or not (1 <= len(raw) <= MAX_RECEIPT_BYTES):
        raise SafetyError('F15: размер квитанции F14 не подтверждён; отказ без изменений.')
    try:
        content = raw.decode('utf-8-sig')
    except UnicodeError:
        raise SafetyError('F15: недопустимая кодировка F14; отказ без изменений.') from None
    if '\x00' in content or '\r' in content.replace('\r\n', ''):
        raise SafetyError('F15: недопустимые символы; отказ без изменений.')
    actual = content.replace('\r\n', '\n')
    reference = f14.Report(f14.scenarios()).text()
    if actual != reference:
        raise SafetyError('F15: квитанция F14 неполная, изменена или не соответствует протоколу; отказ.')


# Named failure modes; every mode must fail closed. This tests a decision
# policy, not a real boot, serial console, device storage, or an OEM rescue tool.
FAILURE_MODES = (
    'stock_ui_unreachable',
    'ssh_unreachable',
    'boot_stalled_before_cron',
    'cron_does_not_start',
    'cron_job_wrong_order',
    'payload_not_persistent',
    'data_not_ready',
    'power_loss_mid_commit',
    'damaged_or_unknown_stock_firmware',
    'no_device_specific_oem_recovery',
    'reset_does_not_clear_custom_start',
    'foreign_mount_detected',
    'stale_or_foreign_transaction_marker',
    'repeated_start_collision',
    'partial_mount_failure',
    'manual_rollback_not_rehearsed',
    'missing_external_console_proof',
    'root_ssh_changed_unexpectedly',
    'firewall_changed_unexpectedly',
    'no_owner_approval',
)

@dataclass(frozen=True)
class RecoveryProposal:
    """Synthetically declared conditions cannot authorize installation."""
    hardware_identity_verified: bool = False
    official_image_verified: bool = False
    stock_partitions_untouched: bool = False
    out_of_band_recovery_documented: bool = False
    recovery_independent_of_boot_ssh_cron: bool = False
    recovery_exercised_on_equivalent_hardware: bool = False
    independent_rollback_rehearsed: bool = False
    safe_interrupted_state_proven: bool = False
    owner_separately_approved: bool = False

    def model_state(self) -> str:
        values = tuple(self.__dict__.values())
        if all(type(v) is bool for v in values) and all(values):
            return 'SYNTHETIC_ALL_TRUE_NOT_HARDWARE_PROOF'
        return 'SYNTHETIC_REFUSE_UNPROVEN'


def real_install_authorized(_proposal: RecoveryProposal) -> bool:
    return False


def scenarios() -> tuple[str, ...]:
    """In-memory explicit failure-injection decision cases."""
    proposal = RecoveryProposal()
    assert proposal.model_state() == 'SYNTHETIC_REFUSE_UNPROVEN'
    all_true = RecoveryProposal(**{key: True for key in proposal.__dict__})
    assert all_true.model_state() == 'SYNTHETIC_ALL_TRUE_NOT_HARDWARE_PROOF'
    checked = ['default_unproven=REFUSE', 'hypothetical_complete=NOT_HARDWARE_PROOF']
    checked.extend('failure_' + mode + '=REFUSE' for mode in FAILURE_MODES)
    for condition in proposal.__dict__:
        altered = dict(all_true.__dict__)
        altered[condition] = False
        assert RecoveryProposal(**altered).model_state() == 'SYNTHETIC_REFUSE_UNPROVEN'
        checked.append('missing_' + condition + '=REFUSE')
    assert not real_install_authorized(all_true)
    checked.append('even_hypothetical_success=INSTALL_BLOCKED')
    return tuple(checked)


PATHS = (
    ('path_stock_web_ui', 'REQUIRES_SUCCESSFUL_NORMAL_BOOT_NOT_EARLY_RECOVERY'),
    ('path_existing_ssh_root', 'REQUIRES_WORKING_SSH_NOT_INDEPENDENT'),
    ('path_reset_button', 'CONFIG_RESET_NOT_PROOF_OF_FIRMWARE_OR_MOUNT_RECOVERY'),
    ('path_official_oem_recovery', 'RN02_SPECIFIC_PROCEDURE_NOT_VERIFIED'),
    ('path_external_uart_tftp', 'NOT_PREPARED_NOT_AUTHORIZED_NOT_PROVEN'),
)
GATES = (
    'owner_has_offline_recovery_materials',
    'verified_stock_firmware_exact_RN02_1_0_64',
    'verified_factory_partitions_backup_and_integrity',
    'out_of_band_path_independent_of_boot_ssh_web_cron',
    'recovery_works_without_current_locale_or_ssh',
    'recovery_steps_tested_on_safe_equivalent_hardware',
    'independent_manual_rollback_documented_and_rehearsed',
    'boot_order_and_storage_readiness_verified',
    'no_unowned_mounts_or_firewall_or_ssh_modified',
    'crash_and_reentry_after_power_loss_safe',
)

@dataclass(frozen=True)
class Report:
    scenarios_checked: tuple[str, ...]

    def text(self, lang: str = 'ru') -> str:
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 independent recovery path design (offline only)',
            'protocol=' + PROTOCOL,
            'state=F15_OUT_OF_BAND_RECOVERY_NOT_PROVEN_INSTALL_BLOCKED',
            'source_f14=OWNER_CATEGORICAL_RECEIPT_VALIDATED_LOCAL_ONLY',
            'normal_boot_paths_are_not_early_boot_recovery=YES',
            *(k + '=' + v for k, v in PATHS),
            'f15_failure_scenarios_checked=' + str(len(self.scenarios_checked)),
            'failure_scenarios_grant_install=NO',
            'synthetic_success_means_hardware_proof=NO',
            *(k + '=NOT_PROVEN' for k in GATES),
            'recommended_architecture=KEEP_STOCK_ZH_CN_UNTOUCHED_AND_REQUIRE_EXTERNAL_RECOVERY',
            'recovery_mechanism_implemented=NO',
            'recovery_mechanism_tested_on_router=NO',
            'reset_button_used=NO',
            'firmware_flash=NO',
            'cron_schedule_modified=NO',
            'cron_contents_read=NO',
            'router_contacted=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'persistent_write_authorized=NO',
            'installation_code_provided=NO',
            'independent_rollback=NOT_PROVEN',
            'next_action=VERIFY_DEVICE_SPECIFIC_EXTERNAL_RECOVERY_DOCUMENTATION_BEFORE_SEPARATELY_APPROVED_HARDWARE_TEST',
            ''))


def inspect_receipt(path: str | Path) -> Report:
    """PC-only local receipt read, no attached device is ever contacted."""
    try:
        file = Path(path)
        if file.suffix.lower() != '.txt' or file.is_symlink() or not file.is_file():
            raise ValueError('not a local text receipt')
        if not (1 <= file.stat().st_size <= MAX_RECEIPT_BYTES):
            raise ValueError('unexpected receipt size')
        raw = file.read_bytes()
    except (OSError, ValueError, TypeError):
        raise SafetyError('F15: локальная квитанция F14 недоступна или не подходит; без изменений.') from None
    parse_f14_receipt(raw)
    return Report(scenarios())
