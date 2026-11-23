"""F17: offline local integrity inventory + carefully scoped community evidence.

No firmware or repair-tool execution; no network; no router I/O; no flash writes.
A local SHA-256 digest is NOT an OEM signature or proof of safe restoration.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import hashlib
import os
import stat
from .core import SafetyError
from . import ruen_v11_oem_recovery_docs_f16 as f16

PROTOCOL = 'BE6500_RUEN_V11_LOCAL_RECOVERY_EVIDENCE_F17'
MAX_RECEIPT_BYTES = 8192
MAX_FIRMWARE_BYTES = 200 * 1024 * 1024
EXACT_STOCK_FILENAME = 'miwifi_rn02_firmware_10c85_1.0.64.bin'
# Community witness: author self-reports repair-tool flashing of BE6500 1.0.43.
# Crucially NOT a demonstrated early-boot recovery, NOT our owner's 1.0.64.
WITNESS_URL = 'https://github.com/openwrt-xiaomi/xmir-patcher/issues/139'
OEM_DOC_URL = 'https://cdn.cnbj1.fds.api.mi-img.com/ics-resources/articles/643f4d73fe3837ff80593ad1.html'
RN02_RELEASE_URL = 'https://mi-wifi.luoxx.top/routers/RN02'

FAILURE_GATES = (
    'incorrect_f16_receipt',
    'local_image_not_present',
    'local_image_name_mismatch',
    'local_image_is_symlink',
    'local_image_exceeds_bounded_size',
    'local_image_changed_during_hash',
    'local_digest_without_oem_signed_reference',
    'cdn_link_without_origin_attestation',
    'download_without_full_byte_validation',
    'self_report_for_1_0_43_not_1_0_64',
    'self_report_not_a_bricked_boot_recovery',
    'repair_tool_unknown_support_for_1_0_64',
    'repair_tool_not_locally_verified',
    'no_independent_out_of_band_path',
    'bootloader_recovery_entry_not_proven',
    'stock_chinese_fallback_not_proven',
    'partitions_and_owner_backups_not_verified',
    'power_loss_reentry_not_verified',
    'unowned_mount_collision_not_checked_on_hardware',
    'no_owner_separate_authorization',
)

def failure_scenarios() -> tuple[str, ...]:
    result=('default=REFUSE','all_local_files_present=STILL_BLOCKED')+tuple('missing_'+x+'=REFUSE' for x in FAILURE_GATES)
    assert len(result)==len(set(result)) and not real_install_allowed()
    return result

def real_install_allowed() -> bool:
    return False

def parse_f16_receipt(raw: bytes) -> None:
    if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_RECEIPT_BYTES:
        raise SafetyError('F17: квитанция F16 отсутствует или слишком велика; отказ.')
    try: text=raw.decode('utf-8-sig')
    except UnicodeError: raise SafetyError('F17: неправильная кодировка квитанции F16; отказ.') from None
    if '\x00' in text or '\r' in text.replace('\r\n',''):
        raise SafetyError('F17: недопустимые символы квитанции F16; отказ.')
    expected=f16.Report(f16.failure_scenarios()).text()
    if text.replace('\r\n','\n') != expected:
        raise SafetyError('F17: квитанция F16 не совпала с исходным протоколом; отказ.')

def _read_receipt(path: str | Path) -> bytes:
    try:
        f=Path(path)
        if f.suffix.lower()!='.txt' or f.is_symlink() or not f.is_file():
            raise ValueError('not a regular receipt')
        if not 1<=f.stat().st_size<=MAX_RECEIPT_BYTES:
            raise ValueError('bad size')
        return f.read_bytes()
    except (OSError,TypeError,ValueError):
        raise SafetyError('F17: невозможно прочитать выбранную квитанцию F16; отказ.') from None

def _local_firmware_digest(filename: str | Path | None) -> tuple[int,str] | None:
    if not filename:
        return None
    try:
        file=Path(filename)
        if file.name.lower()!=EXACT_STOCK_FILENAME or file.is_symlink() or not file.is_file():
            raise ValueError('not an expected stock filename')
        with file.open('rb') as handle:
            before=os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or not 1<=before.st_size<=MAX_FIRMWARE_BYTES:
                raise ValueError('not an allowed regular file size')
            digest=hashlib.sha256()
            total=0
            while True:
                block=handle.read(1024*1024)
                if not block: break
                total+=len(block)
                if total>MAX_FIRMWARE_BYTES: raise ValueError('file too large')
                digest.update(block)
            after=os.fstat(handle.fileno())
            if total!=before.st_size or after.st_size!=before.st_size or after.st_mtime_ns!=before.st_mtime_ns:
                raise ValueError('changed during read')
            return total,digest.hexdigest()
    except (OSError,ValueError,TypeError):
        raise SafetyError('F17: локальный файл прошивки не прошёл проверку имени, типа, размера или неизменности; отказ.') from None

@dataclass(frozen=True)
class Report:
    local_firmware: tuple[int,str] | None
    failure_cases: tuple[str,...]
    def text(self, lang: str='ru') -> str:
        present=self.local_firmware is not None
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 - OEM recovery evidence and local file hash (offline only)',
            'protocol='+PROTOCOL,
            'state=F17_RN02_RECOVERY_NOT_PROVEN_INSTALL_BLOCKED',
            'source_f16=CANONICAL_OWNER_RECEIPT_CHECKED_LOCALLY',
            'new_community_witness=BE6500_STOCK_1_0_43_FLASH_USING_OEM_REPAIR_TOOL_SELF_REPORTED',
            'community_witness_date=2025-12-28',
            'community_witness_version=1.0.43_NOT_1.0.64',
            'community_witness_was_bricked_device=NOT_ESTABLISHED',
            'community_witness_is_owner_device=NO',
            'oem_recovery_tool_supports_1_0_64=NOT_PROVEN',
            'firmware_reference_filename='+EXACT_STOCK_FILENAME,
            'firmware_local_file_present='+('YES' if present else 'NO'),
            'firmware_local_bytes='+ (str(self.local_firmware[0]) if present else 'NOT_AVAILABLE'),
            'firmware_local_sha256='+ (self.local_firmware[1] if present else 'NOT_AVAILABLE'),
            'local_hash_proves_vendor_authenticity=NO',
            'manufacturer_published_signed_digest_verified=NO',
            'file_used_or_executed=NO',
            'file_uploaded_to_router=NO',
            'file_uploaded_to_network=NO',
            'firmware_downloaded_by_manager=NO',
            'local_failure_gates_checked='+str(len(self.failure_cases)),
            'failure_scenarios_grant_install=NO',
            'community_witness_url='+WITNESS_URL,
            'xiaomi_official_repair_guide='+OEM_DOC_URL,
            'rn02_firmware_release_index='+RN02_RELEASE_URL,
            'real_early_boot_recovery=NOT_PROVEN',
            'recovery_after_reboot=NOT_TESTED',
            'independent_rollback=NOT_PROVEN',
            'router_contacted=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'reset_button_used=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'cron_schedule_modified=NO',
            'running_v11_modified=NO',
            'persistent_write_authorized=NO',
            'installation_code_provided=NO',
            'next_action=INDEPENDENTLY_VERIFY_OEM_TOOL_SUPPORT_AND_FIRMWARE_ORIGIN_BEFORE_APPROVED_HARDWARE_TEST',
            ''))

def inspect_receipt(f16_receipt: str | Path, firmware_file: str | Path | None=None) -> Report:
    parse_f16_receipt(_read_receipt(f16_receipt))
    return Report(_local_firmware_digest(firmware_file),failure_scenarios())
