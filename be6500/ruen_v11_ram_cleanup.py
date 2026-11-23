"""F6 FIX2: explicit, strictly guarded disposal of our failed v11 *RAM-only* workspace.

No automatic retry, no reboot, no UCI modifications, no persistent writes. This
operation must be invoked by the user after an independent read-only probe.
"""
from __future__ import annotations
from .core import SafetyError
from . import ruen_v11_state_probe as state
from . import ruen_v11_live_probe as live
from .ruen_v11_trial import ROOT, OWNER, MOUNTS, _mount_scan
from .ruen_v11_rebase import DUALWAN_PATH, STOCK_DUALWAN_SHA

PROTOCOL = 'BE6500_RUEN_V11_RAM_CLEAN_F6_FIX2'


def command():
    # Inputs are fixed developer constants, not user-supplied shell arguments.
    lines = [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/self/mountinfo ] || exit 12',
        # A successful state probe is necessary, but it is NOT sufficient;
        # the deletion command independently rechecks everything.
        "awk '$5==\"/tmp\" {n++;for(i=7;i<=NF;i++) if($i==\"-\") break; if($(i+1)==\"tmpfs\") a++} END{exit !(n==1&&a==1)}' /proc/self/mountinfo || exit 13",
        '[ "$(uci -q get luci.main.lang 2>/dev/null)" = zh_cn ] || exit 14',
        '[ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 15',
        '[ "$(stat -c %a:%u:%g '+ROOT+' 2>/dev/null)" = 700:0:0 ] || exit 16',
        '[ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ] || exit 17',
        '[ "$(stat -c %a:%u:%g:%h '+ROOT+'/owner 2>/dev/null)" = 600:0:0:1 ] || exit 18',
        '[ "$(cat '+ROOT+'/owner 2>/dev/null)" = '+OWNER+' ] || exit 19',
        'for x in '+ROOT+'/payload '+ROOT+'/mirror '+ROOT+'/mirror/i18n '+ROOT+'/mirror/inc; do',
        '  [ -d "$x" ] && [ ! -L "$x" ] || exit 20',
        'done',
        # Top-level workspace can contain only the owner marker and two known dirs.
        'for x in '+ROOT+'/* '+ROOT+'/.[!.]* '+ROOT+'/..?*; do',
        '  [ -e "$x" ] || [ -L "$x" ] || continue',
        '  case "$x" in '+ROOT+'/owner|'+ROOT+'/payload|'+ROOT+'/mirror) ;; *) exit 21;; esac',
        'done',
        # The private payload directory only contains the nine expected files.
        'for x in '+ROOT+'/payload/* '+ROOT+'/payload/.[!.]* '+ROOT+'/payload/..?*; do',
        '  [ -e "$x" ] || [ -L "$x" ] || continue',
        '  case "$x" in',
        '    '+ROOT+'/payload/ru.bin|'+ROOT+'/payload/en.bin|'+ROOT+'/payload/gjs.bin|'+ROOT+'/payload/sysinfo.bin|'+ROOT+'/payload/sysinfo_ap.bin|'+ROOT+'/payload/index.bin|'+ROOT+'/payload/apindex.bin|'+ROOT+'/payload/wifi.bin|'+ROOT+'/payload/dualwan.bin) ;;',
        '    *) exit 22;;',
        '  esac',
        '  [ -f "$x" ] && [ ! -L "$x" ] || exit 23',
        'done',
        # Refuse any mount nested under our RAM workspace, even though no
        # v11 LuCI targets are mounted. Do not accidentally recurse into it.
        "awk '$5==\""+ROOT+"\" || index($5,\""+ROOT+"/\")==1 {bad++} END{exit (bad!=0)}' /proc/self/mountinfo || exit 24",
        _mount_scan()+' || exit 25',
        '[ -f '+DUALWAN_PATH+' ] && [ ! -L '+DUALWAN_PATH+' ] || exit 26',
        '[ "$(stat -c %s:%h '+DUALWAN_PATH+' 2>/dev/null)" = 10349:1 ] || exit 27',
        '[ "$(sha256sum '+DUALWAN_PATH+' | cut -d " " -f1)" = '+STOCK_DUALWAN_SHA+' ] || exit 28',
        # This is the one and only destructive operation. The fixed absolute
        # path is under a uniquely identified /tmp tmpfs; never use $HOME,
        # wildcard expansion, variables or a persistent filesystem target.
        'rm -rf '+ROOT+' || exit 30',
        '[ ! -e '+ROOT+' ] && [ ! -L '+ROOT+' ] || exit 31',
        'printf "CLEANED|'+PROTOCOL+'\\n"',
    ]
    cmd='\n'.join(lines)
    if len(cmd.encode('utf-8'))>8500:
        raise AssertionError('v11 cleanup command too long')
    return cmd


class Receipt:
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — v11 guarded RAM workspace cleanup',
            'protocol='+PROTOCOL,
            'state=OWN_V11_RAM_WORKSPACE_CLEANED_AND_RECHECKED',
            'language=zh_cn',
            'v11_mounts=none',
            'workspace=absent',
            'other_luci_mounts=no',
            'dualwan_stock=match',
            'router_write=OWN_TMPFS_WORKSPACE_REMOVAL_ONLY',
            'persistent_write=NO',
            'web_language_changed=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'xmir_modified=NO',
            'router_reboot=NO',
            'trial_started=NO',
            'automatic_trial_retry=NO',
            'private_contents_exported=NO',''))


def _safe_flags(flags):
    return (flags['language']=='zh_cn' and flags['tmpfs']=='yes' and
            flags['owner']=='ours' and flags['other_luci_mounts']=='no' and
            flags['shared_9ac_mountpoints']=='no' and flags['required_tools']=='yes' and
            all(flags['mount_'+k]=='none' for k,_,_ in MOUNTS))


def cleanup(session):
    before=state.inspect(session)
    if not _safe_flags(before.flags) or 'state=V11_RAM_DIR_PRESENT_NO_MOUNTS' not in before.text():
        raise SafetyError('v11: остаток RAM не подтверждён безопасным, очищать нельзя.')
    baseline=live.inspect(session)
    if baseline.language!='zh_cn' or baseline.mounts!='none' or baseline.dualwan!='match':
        raise SafetyError('v11: штатный Dual WAN не подтверждён, очищать нельзя.')
    try:
        rc,stdout,stderr=session.run(command(),timeout=45,limit=256)
    except Exception:
        raise SafetyError('v11: очистка RAM завершилась неопределённо. Не повторяйте; проверьте состояние v11 только чтением.') from None
    if rc!=0 or stderr.strip() or stdout!='CLEANED|'+PROTOCOL+'\n':
        raise SafetyError('v11: очистка RAM не подтверждена. Не повторяйте; проверьте состояние v11 только чтением.')
    # Verify independently on a second channel. If this fails, do not claim
    # success or silently rerun the irreversible action.
    after=state.inspect(session)
    if (after.flags['owner']!='absent' or after.flags['tmpfs']!='yes' or
        after.flags['language']!='zh_cn' or after.flags['other_luci_mounts']!='no' or
        after.flags['shared_9ac_mountpoints']!='no' or
        any(after.flags['mount_'+k]!='none' for k,_,_ in MOUNTS) or
        'state=NO_V11_FILES_OR_MOUNTS_FOUND' not in after.text()):
        raise SafetyError('v11: очистка требует дополнительной проверки состояния. Не повторяйте действие.')
    return Receipt()
