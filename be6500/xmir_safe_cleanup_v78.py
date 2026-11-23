"""Conservative handling of *known, inactive* XMiR staging leftovers.

This is NOT a universal XMiR uninstaller. Only three precisely hash-pinned
files are moved to reversible fixed quarantine names. Active firmware hooks,
cron/boot references, mounts, unfamiliar files or uncertain identity fail
closed before ANY write. SSH/root, firewall, original LuCI and NVRAM are never
modified. No private 9L/9E archives are bundled or accessed.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .router_language_diagnostics import inspect_language_inventory
from .router_xmir_backup import PINNED, AUDIT_MAP

PROTOCOL='BE6500_XMIR_SAFE_INACTIVE_HOLD_V78'
KNOWN = tuple((AUDIT_MAP[k], n, h) for k,n,h in PINNED if k in ('old_script','stage_ru','stage_en'))
assert len(KNOWN)==3 and all(p.startswith('/etc/crontabs/patches/') for p,_,_ in KNOWN)
SUFFIX='.be6500-xmir9z-hold'

@dataclass(frozen=True)
class Inspection:
    state:str
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / MiWiFi 1.0.64 — known XMiR leftovers',
               'protocol='+PROTOCOL,'state='+self.state,'read_only=YES',
               'unknown_files_deleted=NO','ssh_modified=NO','firewall_modified=NO',
               'factory_files_modified=NO',''))

def _classify(report):
    flags=dict(report.flags); paths=dict(report.paths)
    if any(flags[k]=='yes' for k in ('mount_luci','mount_xq','cron_lang','boot_lang')):
        return 'ACTIVE'
    if flags['firewall_lang_enabled']=='yes':return 'ACTIVE'
    if flags['firewall_lang_enabled']=='other' or flags['firewall_lang_path']=='other':return 'UNKNOWN'
    if flags['firewall_lang']=='yes' and (flags['firewall_lang_enabled']!='no' or flags['firewall_lang_path']!='expected'):
        return 'UNKNOWN'
    keys=('lang_script','stage_ru','stage_en')
    present=tuple(paths[k] for k in keys)
    if any(x not in ('file','absent') for x in present):return 'UNKNOWN'
    if present==('absent',)*3:return 'ABSENT'
    if present==('file',)*3:
        # A completely absent legacy hook with no live mounts is inert.
        # Do NOT remove those bytes: owner cannot be independently proven.
        if (flags['firewall_lang']=='no' and flags['firewall_lang_path']=='absent' and
                flags['firewall_lang_enabled']=='absent'):
            return 'DORMANT'
        # Quarantine requires an *existing, explicitly disabled* old hook.
        return 'INACTIVE_FILES' if (flags['firewall_lang']=='yes' and
             flags['firewall_lang_enabled']=='no' and
             flags['firewall_lang_path']=='expected') else 'UNKNOWN'
    return 'UNKNOWN'

def inspect(session,verified_web=None):
    return Inspection(_classify(inspect_language_inventory(session,verified_web=verified_web)))

def command():
    # Literal, constant paths; only move three already inactive, exact bytes.
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d /etc/crontabs/patches ] && [ ! -L /etc/crontabs/patches ] || exit 12',
        '[ "$(uci -q get firewall.auto_lang_patch.enabled 2>/dev/null)" = 0 ] || exit 13',
        '[ "$(uci -q get firewall.auto_lang_patch.path 2>/dev/null)" = /etc/crontabs/patches/lang_patch.sh ] || exit 14',
        '[ -r /proc/mounts ] && [ -r /proc/self/mountinfo ] || exit 15',
        'if grep -Fq " /usr/lib/lua/luci " /proc/mounts || grep -Fq " /usr/share/xiaoqiang " /proc/mounts; then exit 16; fi',
        'if [ -f /etc/crontabs/root ] && grep -Fq /lang_patch.sh /etc/crontabs/root; then exit 17; fi',
        'if [ -f /etc/init.d/boot ] && grep -Fq /lang_patch.sh /etc/init.d/boot; then exit 18; fi',
        'for t in stat sha256sum uci mv grep; do command -v "$t" >/dev/null 2>&1 || exit 19; done',
        'case "$(uci -q get luci.main.lang 2>/dev/null)" in zh_cn|zh-cn) ;; *) exit 20;; esac',
    ]
    for src,size,digest in KNOWN:
        dst=src+SUFFIX
        lines.extend([
            '[ -f '+src+' ] && [ ! -L '+src+' ] || exit 21',
            '[ ! -e '+dst+' ] && [ ! -L '+dst+' ] || exit 22',
            '[ "$(stat -c %s:%u:%g:%h '+src+' 2>/dev/null)" = '+str(size)+':0:0:1 ] || exit 23',
            '[ "$(sha256sum '+src+' | cut -d " " -f1)" = '+digest+' ] || exit 24',
        ])
    for src,size,digest in KNOWN:
        dst=src+SUFFIX
        lines.extend([
            'mv '+src+' '+dst+' || exit 30',
            '[ ! -e '+src+' ] && [ -f '+dst+' ] && [ ! -L '+dst+' ] || exit 31',
            '[ "$(sha256sum '+dst+' | cut -d " " -f1)" = '+digest+' ] || exit 32',
        ])
    lines.append("printf 'QUARANTINED\\n'")
    result='\n'.join(lines)
    assert len(result.encode('ascii'))<8000
    return result

@dataclass(frozen=True)
class Receipt:
    state:str
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / MiWiFi 1.0.64 — XMiR isolated cleanup',
              'protocol='+PROTOCOL,'state='+self.state,
              'known_inactive_staging_files_quarantined=3',
              'full_XMiR_removal=NO','permanent_file_deletion=NO',
              'RAM_backed_etc_may_restore_after_reboot=YES',
              'firewall_modified=NO','ssh_root_modified=NO','factory_files_modified=NO',
              'router_reboot=NO',''))

def quarantine(session,verified_web=None):
    before=inspect(session,verified_web)
    if before.state!='INACTIVE_FILES':
        raise SafetyError('XMiR: точечная очистка невозможна. Обнаружен активный, неполный '
                          'или уже удалённый патчер; ничего не изменено.')
    try:
        rc,out,err=session.run(command(),timeout=50,limit=256)
    except Exception:
        raise SafetyError('XMiR: связь прервалась при перемещении. Состояние неизвестно, '
                          'повторять вслепую запрещено.') from None
    if rc!=0 or err.strip() or out!='QUARANTINED\n':
        raise SafetyError('XMiR: перемещение файлов не подтверждено. Проверьте состояние '
                          'перед новой попыткой, не изменяйте SSH/root.')
    after=inspect(session,verified_web)
    if after.state!='ABSENT':
        raise SafetyError('XMiR: после перемещения остались необычные файлы или активные крючки. '
                          'Повторно очищать нельзя.')
    return Receipt('THREE_KNOWN_INACTIVE_FILES_HELD')
