"""9AF FIX2: identify the *read-only* preflight refusal, without retrying trial.

Consumes private backup metadata locally; the SSH command is the exact
9AF preflight: no mkdir, cp, mount, UCI set, or file write on the router.
Exports only an enumerated failure group and check name, never hashes,
paths, raw output, private ZIP bytes, or device-specific values.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path

from .core import SafetyError
from .ruen_live_rebase import load_9aa
from .ruen_screen_rebase_9ae import load_9ad
from .ruen_v7_trial_9af import _preflight_v7, PROTOCOL as TRIAL_PROTOCOL
from .xmir_one_byte_switch import create_plan

PROTOCOL = 'BE6500_RUEN_V7_PREFLIGHT_9AF_FIX2'

# No raw stderr/stdout or file metadata is ever reflected to the user.
FAILURES = {
    10: ('ROOT_ACCESS', 'root'),
    11: ('REQUIRED_TOOL', 'base_tools'),
    12: ('REQUIRED_DIRECTORY', 'base_dirs'),
    13: ('CONFIG_FILES', 'config_files'),
    14: ('OLD_LUCI_OVERLAY', 'old_mount'),
    15: ('XMIR_AUTOSTART', 'xmir_enabled'),
    16: ('XMIR_HOOK_PATH', 'xmir_path'),
    17: ('SSH_HOOK', 'ssh_section'),
    18: ('SSH_HOOK', 'ssh_path'),
    19: ('SSH_HOOK', 'ssh_enabled'),
    20: ('LANGUAGE', 'zh_cn'),
    21: ('DIRTY_UCI', 'uci_pending_changes'),
    22: ('CONFIG_HASH', 'hash_command'),
    23: ('CONFIG_HASH', 'firewall'),
    24: ('CONFIG_HASH', 'luci'),
    25: ('LEGACY_QUARANTINE', 'old_file_present'),
    26: ('LEGACY_QUARANTINE', 'held_file_absent'),
    27: ('LEGACY_QUARANTINE', 'held_size'),
    28: ('LEGACY_QUARANTINE', 'held_hash'),
    29: ('CONFIG_HASH', 'firewall_final'),
    40: ('DIRTY_UCI', 'luci_pending_changes'),
    41: ('LANGUAGE_REGISTRY', 'russian'),
    42: ('LANGUAGE_REGISTRY', 'english'),
    43: ('REQUIRED_TOOL', 'trial_tools'),
    44: ('OLD_TRIAL_FILES', 'untrusted_9ac_workspace'),
    45: ('DIRECTORY_LAYOUT', 'i18n'),
    46: ('DIRECTORY_LAYOUT', 'inc'),
    47: ('OLD_LUCI_OVERLAY', 'mounts_file'),
    48: ('ORIGINAL_FILE', 'hash_command'),
    49: ('ORIGINAL_FILE', 'expected_absent'),
    50: ('ORIGINAL_FILE', 'file_type'),
    51: ('ORIGINAL_FILE', 'sha256'),
    52: ('ORIGINAL_FILE', 'metadata'),
    53: ('MOUNT_INFO', 'mountinfo_unreadable'),
    54: ('TEMP_STORAGE', 'tmpfs_layout'),
    55: ('OLD_LUCI_OVERLAY', 'mountinfo'),
    60: ('LANGUAGE', 'zh_cn_final'),
    61: ('OLD_TRIAL_FILES', 'v7_directory_exists'),
    62: ('OLD_LUCI_OVERLAY', 'other_luci_mounts'),
    63: ('DIRECTORY_LAYOUT', 'web'),
    64: ('DIRECTORY_LAYOUT', 'wifi_parent'),
    65: ('SCREEN_INDEX', 'type'),
    66: ('SCREEN_INDEX', 'sha256'),
    67: ('SCREEN_INDEX', 'metadata'),
    68: ('SCREEN_APINDEX', 'type'),
    69: ('SCREEN_APINDEX', 'sha256'),
    70: ('SCREEN_APINDEX', 'metadata'),
    71: ('SCREEN_WIFI', 'type'),
    72: ('SCREEN_WIFI', 'sha256'),
    73: ('SCREEN_WIFI', 'metadata'),
}


@dataclass(frozen=True)
class Report:
    state: str
    category: str
    check: str
    code: int

    def text(self, lang='ru') -> str:
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — v7 read-only preflight',
            'protocol='+PROTOCOL,
            'state='+self.state,
            'category='+self.category,
            'check='+self.check,
            'check_code='+str(self.code),
            'preflight_only=YES',
            'trial_retry_authorized=NO',
            'private_contents_exported=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'xmir_modified=NO',
            '',
        ))


def inspect(session, archive_9l, archive_9aa, archive_9ad):
    """Reproduce the identical router preflight only; never create trial files."""
    # Do all private file verification before contacting the router.
    plan=create_plan(archive_9l)
    manifest_aa,_=load_9aa(Path(archive_9aa))
    manifest_ad,_=load_9ad(Path(archive_9ad))
    if (manifest_aa['baseline_firewall_sha256']!=plan.disabled_sha or
        manifest_aa['baseline_luci_sha256']!=plan.luci_sha or
        manifest_ad['firewall_sha256']!=plan.disabled_sha or
        manifest_ad['luci_sha256']!=plan.luci_sha):
        raise SafetyError('9AF FIX2: приватные копии относятся к разным состояниям; отказ без обращения к роутеру.')
    script=_preflight_v7(plan,manifest_aa,manifest_ad)
    # Never echo raw SSH data, even when the remote command fails.
    try:
        rc,out,err=session.run(script,timeout=45,limit=256)
    except Exception:
        raise SafetyError('9AF FIX2: read-only проверка прервана; изменения запрещены.') from None
    if type(rc) is not int or rc<0 or rc>255:
        raise SafetyError('9AF FIX2: недопустимый код ответа SSH; отказ.')
    if err.strip():
        raise SafetyError('9AF FIX2: нештатный ответ SSH; причина требует уточнения.')
    if rc==0 and out=='READY|'+TRIAL_PROTOCOL+'\n':
        return Report('PREFLIGHT_PASSED_READONLY','NONE','all_checks',0)
    if rc in FAILURES and not out.strip():
        category,check=FAILURES[rc]
        return Report('PREFLIGHT_BLOCKED',category,check,rc)
    # Unexpected stdout is never displayed or treated as proof of success.
    return Report('PREFLIGHT_UNDETERMINED','UNKNOWN','unexpected_response',rc)
