"""F14: PC-only fail-closed decision model for v11 independent recovery.

Consumes an F13 receipt selected by the owner. No SSH, router, persistence,
cron task, private project archive, or filesystem modification is performed.
Synthetic complete conditions are NOT proof of real recovery or authorization.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from .core import SafetyError
from . import ruen_v11_cron_candidate_f13 as f13

PROTOCOL = 'BE6500_RUEN_V11_INDEPENDENT_RECOVERY_GATE_F14'
F13_HEADER = 'BE6500 RN02 / 1.0.64 — RU/EN v11 deferred cron candidate (read only)'
MAX_RECEIPT_BYTES = 4096

# Only the exact F13 status and its safety invariants can be used as evidence.
F13_FIXED = (
    ('protocol', f13.PROTOCOL),
    ('state', 'DEFERRED_CRON_STATIC_CANDIDATE_NOT_INSTALLABLE'),
    ('f12_state', 'ETC_RAM_BACKED_RC_NOT_PERSISTENT'),
    ('current_v11_trial', 'ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED'),
)
F13_TAIL = (
    ('cron_contents_read', 'NO'),
    ('cron_task_execution', 'NOT_TESTED'),
    ('cron_scheduling_after_boot', 'NOT_PROVEN'),
    ('cron_survival_after_reboot', 'NOT_PROVEN'),
    ('cron_starts_after_firewall', 'STATIC_ONLY'),
    ('early_boot_failure_recovery', 'NOT_AVAILABLE_VIA_CRON'),
    ('independent_rollback', 'NOT_PROVEN'),
    ('locale_autostart_installed', 'NO'),
    ('persistent_write_authorized', 'NO'),
    ('router_write', 'NONE'),
    ('router_reboot', 'NO'),
    ('running_v11_modified', 'NO'),
    ('ssh_root_modified', 'NO'),
    ('firewall_modified', 'NO'),
    ('private_contents_exported', 'NO'),
)


def parse_f13_receipt(raw: bytes) -> dict[str, str]:
    """Read only an exact allowlisted F13 receipt. Reject drift and other files.

    No diagnostic echoes any part of an invalid file (which may be private).
    """
    if not isinstance(raw, bytes) or not (1 <= len(raw) <= MAX_RECEIPT_BYTES):
        raise SafetyError('F14: размер квитанции F13 не подтверждён; отказ без изменений.')
    try:
        content = raw.decode('utf-8-sig')
    except UnicodeError:
        raise SafetyError('F14: неверная кодировка квитанции; отказ без изменений.') from None
    if '\x00' in content or '\r' in content.replace('\r\n', ''):
        raise SafetyError('F14: недопустимые символы квитанции; отказ без изменений.')
    lines = content.splitlines()
    expected_len = 1 + len(F13_FIXED) + len(f13.FIELDS) + len(F13_TAIL)
    if len(lines) != expected_len or lines[0] != F13_HEADER:
        raise SafetyError('F14: формат или полнота квитанции F13 не подтверждены.')
    pairs = []
    for line in lines[1:]:
        if line.count('=') != 1:
            raise SafetyError('F14: лишние либо повреждённые поля квитанции.')
        pairs.append(tuple(line.split('=', 1)))
    keys = [k for k, _ in pairs]
    expected_keys = ([k for k, _ in F13_FIXED] + list(f13.FIELDS) +
                     [k for k, _ in F13_TAIL])
    if keys != expected_keys or len(set(keys)) != len(keys):
        raise SafetyError('F14: порядок или состав полей квитанции не подтверждён.')
    parsed = dict(pairs)
    if any(parsed[k] != v for k, v in F13_FIXED + F13_TAIL):
        raise SafetyError('F14: квитанция не соответствует безопасному состоянию F13.')
    facts = {k: parsed[k] for k in f13.FIELDS}
    if any(facts[k] not in f13.ALLOWED[k] for k in f13.FIELDS):
        raise SafetyError('F14: неизвестная категория F13; отказ.')
    if f13.classify(facts) != 'DEFERRED_CRON_STATIC_CANDIDATE_NOT_INSTALLABLE':
        raise SafetyError('F14: текущее состояние cron не соответствует F13; отказ.')
    return facts


@dataclass(frozen=True)
class SyntheticRecovery:
    """Hypothetical simulation only; no claims of real boot behavior."""
    known_owner: bool = False
    stock_chinese_untouched: bool = False
    payload_verified: bool = False
    persistence_verified: bool = False
    boot_order_verified: bool = False
    watchdog_independent: bool = False
    interrupted_state_safe: bool = False
    unmount_verified: bool = False
    ssh_firewall_independent: bool = False
    no_external_mounts: bool = False

    def model_state(self) -> str:
        if all(type(value) is bool for value in self.__dict__.values()) and all(self.__dict__.values()):
            return 'SYNTHETIC_HYPOTHETICAL_GATES_COMPLETE_NOT_HARDWARE_PROOF'
        return 'SYNTHETIC_REFUSE_UNPROVEN_OR_FAULT'


HARDWARE_UNPROVEN = (
    'stock_zh_cn_independently_usable_after_failure',
    'payload_survives_real_reboot',
    'boot_execution_after_data_ready',
    'watchdog_does_not_depend_on_cron',
    'no_unowned_mount_removal',
    'repeated_start_safe',
    'partial_failure_recovery_on_real_hardware',
    'independent_manual_recovery_procedure',
)


def scenarios() -> tuple[str, ...]:
    """Fail-closed fault matrix, entirely in RAM on the PC."""
    results = []
    default = SyntheticRecovery()
    assert default.model_state() == 'SYNTHETIC_REFUSE_UNPROVEN_OR_FAULT'
    results.append('real_evidence_default=REFUSE')
    perfect = SyntheticRecovery(**{k: True for k in default.__dict__})
    assert perfect.model_state() == 'SYNTHETIC_HYPOTHETICAL_GATES_COMPLETE_NOT_HARDWARE_PROOF'
    results.append('hypothetical_all_true=NOT_HARDWARE_PROOF')
    for key in default.__dict__:
        failed = replace(perfect, **{key: False})
        assert failed.model_state() == 'SYNTHETIC_REFUSE_UNPROVEN_OR_FAULT'
        results.append('single_failure_' + key + '=REFUSE')
    for key in default.__dict__:
        failed = replace(perfect, **{key: 'yes'})
        assert failed.model_state() == 'SYNTHETIC_REFUSE_UNPROVEN_OR_FAULT'
        results.append('invalid_field_' + key + '=REFUSE')
    # Real route stays blocked even for a hypothetical success.
    assert not real_install_authorized(perfect)
    results.append('real_install_despite_synthetic_success=REFUSE')
    return tuple(results)


def real_install_authorized(_: SyntheticRecovery) -> bool:
    """This diagnostic has no capability to grant install authorization."""
    return False


@dataclass(frozen=True)
class Report:
    cases: tuple[str, ...]

    def text(self, lang='ru') -> str:
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 independent recovery review (offline only)',
            'protocol=' + PROTOCOL,
            'state=F14_INDEPENDENT_RECOVERY_NOT_PROVEN_INSTALL_BLOCKED',
            'f13_receipt=OWNER_SUPPLIED_CATEGORICAL_TEXT_VALIDATED_LOCAL_ONLY',
            'f13_cron_role=LATE_START_CANDIDATE_ONLY',
            'f13_etc_state=RAM_BACKED_NOT_PERSISTENT',
            'safety_scenarios_checked=' + str(len(self.cases)),
            'all_failure_scenarios_refused=YES',
            'synthetic_success_means_hardware_proof=NO',
            *(key + '=NOT_PROVEN' for key in HARDWARE_UNPROVEN),
            'early_boot_recovery_via_cron=NOT_POSSIBLE',
            'fallback_to_stock_chinese_on_real_failure=NOT_PROVEN',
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
            'next_action=DESIGN_INDEPENDENT_RECOVERY_AND_PROVE_REBOOT_WITH_SEPARATE_APPROVAL',
            ''))


def inspect_receipt(path: str | Path) -> Report:
    """PC-only open of a selected F13 .txt; never open any router path."""
    try:
        file = Path(path)
        if file.suffix.lower() != '.txt' or file.is_symlink() or not file.is_file():
            raise ValueError('not a selected text file')
        if not (1 <= file.stat().st_size <= MAX_RECEIPT_BYTES):
            raise ValueError('unexpected size')
        raw = file.read_bytes()
    except (OSError, ValueError, TypeError):
        raise SafetyError('F14: файл квитанции F13 недоступен или не подходит; без изменений.') from None
    parse_f13_receipt(raw)
    return Report(scenarios())
