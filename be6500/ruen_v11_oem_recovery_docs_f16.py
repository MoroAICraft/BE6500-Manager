"""F16: fixed, cited OEM recovery documentation assessment. OFFLINE ONLY.

The F16 status never authorizes writes, resets, a reboot, or an installation.
Search findings are dated 2026-11-22; they are not evidence of device support.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from .core import SafetyError
from . import ruen_v11_recovery_paths_f15 as f15

PROTOCOL = 'BE6500_RUEN_V11_OEM_RECOVERY_DOC_REVIEW_F16'
MAX_RECEIPT_BYTES = 4096
SOURCE_DATE = '2026-11-22'
# Only links to descriptive pages. None is a firmware download or a command.
SOURCES = (
    ('xiaomi_oem_repair_guide', 'https://cdn.cnbj1.fds.api.mi-img.com/ics-resources/articles/643f4d73fe3837ff80593ad1.html'),
    ('xiaomi_oem_tool_page', 'https://www.miwifi.com/miwifi_download.html'),
    ('rn02_release_index', 'https://mi-wifi.luoxx.top/routers/RN02'),
    ('rn02_community_recovery_status', 'https://github.com/pir0c0pter0/xiaomi-be6500-openwrt'),
)

def parse_f15_receipt(raw: bytes) -> None:
    if not isinstance(raw, bytes) or not (1 <= len(raw) <= MAX_RECEIPT_BYTES):
        raise SafetyError('F16: размер квитанции F15 недопустим; отказ без изменений.')
    try:
        content = raw.decode('utf-8-sig')
    except UnicodeError:
        raise SafetyError('F16: кодировка F15 недопустима; отказ без изменений.') from None
    if '\x00' in content or '\r' in content.replace('\r\n',''):
        raise SafetyError('F16: посторонние символы F15; отказ без изменений.')
    actual = content.replace('\r\n','\n')
    reference = f15.Report(f15.scenarios()).text()
    if actual != reference:
        raise SafetyError('F16: квитанция F15 не соответствует точному протоколу; отказ.')

# Mock/synthetic failures with explicit fail-closed outcomes, no device access.
DOCUMENT_GATES = (
    'oem_general_guide_does_not_name_RN02',
    'oem_tool_present_but_no_test_on_RN02',
    'third_party_firmware_index_not_signature_verification',
    'oem_firmware_hash_not_verified',
    'no_owner_held_firmware_copy_proven',
    'recovery_usb_or_ethernet_link_unproven',
    'reset_button_not_early_boot_recovery_proof',
    'uart_uboot_access_not_tested_by_owner',
    'serial_pinout_not_verified_on_owner_router',
    'community_ram_boot_not_verified',
    'a_b_slot_restore_not_verified',
    'factory_art_bdata_restore_not_verified',
    'power_loss_reentry_unproven',
    'no_independent_rollback_rehearsal',
    'unknown_boot_chain_support',
    'missing_separate_owner_approval',
)

def failure_scenarios() -> tuple[str, ...]:
    checked=['default=REFUSE', 'hypothetical_all_supported=STILL_BLOCKED']
    checked.extend('missing_'+x+'=REFUSE' for x in DOCUMENT_GATES)
    assert len(checked)==len(set(checked))
    assert not real_install_allowed()
    return tuple(checked)

def real_install_allowed() -> bool:
    return False

@dataclass(frozen=True)
class Report:
    scenarios_checked: tuple[str, ...]
    def text(self, lang: str='ru') -> str:
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 - RU/EN v11 OEM recovery document review (offline only)',
            'protocol='+PROTOCOL,
            'state=F16_OEM_RECOVERY_RN02_NOT_PROVEN_INSTALL_BLOCKED',
            'source_f15=OWNER_CATEGORICAL_RECEIPT_VALIDATED_LOCAL_ONLY',
            'documentation_checked_as_of='+SOURCE_DATE,
            'oem_repair_tool=DOCUMENTED_FOR_XIAOMI_ROUTER_FAMILY',
            'oem_repair_guide=GENERIC_AX9000_AND_NEWER_NOT_EXPLICIT_RN02',
            'rn02_1_0_64_stock_firmware_link=CATALOGUED_ON_XIAOMI_CDN',
            'rn02_firmware_binary_bytes_verified=NO',
            'rn02_firmware_signature_or_sha256_verified=NO',
            'rn02_support_by_oem_tool=NOT_PROVEN',
            'oem_tool_success_on_this_RN02=NOT_PROVEN',
            'bootloader_tftp_or_recovery_entry_on_this_RN02=NOT_PROVEN',
            'uart_uboot_readonly_capability_on_this_RN02=NOT_PROVEN',
            'public_rn02_openwrt_port=RAM_IMAGE_BUILT_HARDWARE_BOOT_NOT_PROVEN',
            'normal_web_firmware_upgrade_independent_of_boot=NO',
            'reset_button_is_firmware_recovery_proof=NO',
            'independent_recovery_path_usable=NOT_PROVEN',
            'document_failure_gates_checked='+str(len(self.scenarios_checked)),
            'failure_scenarios_grant_install=NO',
            *(key+'='+url for key,url in SOURCES),
            'firmware_downloaded=NO',
            'firmware_flashing=NO',
            'router_contacted=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'reset_button_used=NO',
            'cron_schedule_modified=NO',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'persistent_write_authorized=NO',
            'installation_code_provided=NO',
            'independent_rollback=NOT_PROVEN',
            'next_action=CONFIRM_RN02_OEM_TOOL_SUPPORT_AND_BACKUP_OFFLINE_THEN_PLAN_SEPARATELY_APPROVED_RECOVERY_TEST',
            ''))

def inspect_receipt(path: str | Path) -> Report:
    try:
        file=Path(path)
        if file.suffix.lower()!='.txt' or file.is_symlink() or not file.is_file():
            raise ValueError('expected ordinary local text')
        if not (1 <= file.stat().st_size <= MAX_RECEIPT_BYTES):
            raise ValueError('unexpected receipt length')
        raw=file.read_bytes()
    except (OSError,ValueError,TypeError):
        raise SafetyError('F16: локальная квитанция F15 недоступна или не подходит; без изменений.') from None
    parse_f15_receipt(raw)
    return Report(failure_scenarios())
