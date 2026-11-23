"""9AF FIX1: Strictly read-only classification of prior v7 RAM trial failure.

This does NOT attempt to retry, unmount, delete, patch, read private files,
change UCI, or invoke firewall. Only fixed public paths and mount metadata.
"""
from __future__ import annotations
import re
from .core import SafetyError
from .ruen_v7_trial_9af import ROOT, OWNER, MOUNTS, PROTOCOL as TRIAL_PROTOCOL

PROTOCOL = 'BE6500_RUEN_V7_STATE_PROBE_9AF_FIX1'
FIELDS = ('language','tmpfs','owner','mount_i18n','mount_inc','mount_index',
          'mount_apindex','other_luci_mounts','shared_9ac_mountpoints','required_tools')
ALLOWED = {
    'language': {'zh_cn','other','unknown'},
    'tmpfs': {'yes','no','unknown'},
    'owner': {'absent','ours','unknown'},
    'mount_i18n': {'none','ours','foreign','multiple','unknown'},
    'mount_inc': {'none','ours','foreign','multiple','unknown'},
    'mount_index': {'none','ours','foreign','multiple','unknown'},
    'mount_apindex': {'none','ours','foreign','multiple','unknown'},
    'other_luci_mounts': {'yes','no','unknown'},
    'shared_9ac_mountpoints': {'yes','no','unknown'},
    'required_tools': {'yes','no'},
}

def command() -> str:
    """A constant POSIX script: emits enumerated state only, no raw paths/data."""
    script = [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/self/mountinfo ] || exit 12',
        'lang=$(uci -q get luci.main.lang 2>/dev/null) || lang=unknown',
        'case "$lang" in zh_cn) printf "language=zh_cn\\n";; unknown|"") printf "language=unknown\\n";; *) printf "language=other\\n";; esac',
        "if awk '$5==\"/tmp\" {n++;for(i=7;i<=NF;i++) if($i==\"-\") break; if($(i+1)==\"tmpfs\") a++} END{exit !(n==1&&a==1)}' /proc/self/mountinfo; then printf 'tmpfs=yes\\n'; else printf 'tmpfs=no\\n'; fi",
        'owner=absent',
        'if [ -e '+ROOT+' ] || [ -L '+ROOT+' ]; then',
        '  owner=unknown',
        '  if [ -d '+ROOT+' ] && [ ! -L '+ROOT+' ] && [ -f '+ROOT+'/owner ] && [ ! -L '+ROOT+'/owner ]; then',
        '    if [ "$(cat '+ROOT+'/owner 2>/dev/null)" = '+OWNER+' ]; then owner=ours; fi',
        '  fi',
        'fi',
        'printf "owner=%s\\n" "$owner"',
        'check_mount() {',
        '  name="$1"; dest="$2"; src="$3"',
        "  count=$(awk -v d=\"$dest\" '$5==d{n++} END{print n+0}' /proc/self/mountinfo) || count=unknown",
        '  case "$count" in',
        '    0) v=none;;',
        '    1) v=foreign;',
        '       if [ "$owner" = ours ] && [ ! -L "$dest" ] && [ ! -L "$src" ] && [ -e "$src" ] && [ -e "$dest" ]; then',
        '         a=$(stat -c %d:%i "$src" 2>/dev/null) || a=bad',
        '         b=$(stat -c %d:%i "$dest" 2>/dev/null) || b=bad2',
        '         if [ "$a" = "$b" ]; then v=ours; fi',
        '       fi;;',
        '    unknown) v=unknown;;',
        '    *) v=multiple;;',
        '  esac',
        '  printf "mount_%s=%s\\n" "$name" "$v"',
        '}',
    ]
    for name, dest, src in MOUNTS:
        script.append('check_mount '+name+' '+dest+' '+src)
    excluded = ' && '.join('$5!="'+dest+'"' for _,dest,_ in MOUNTS)
    script.extend([
        "if awk '$5 ~ /^\\/usr\\/lib\\/lua\\/luci(\\/|$)/ && " + excluded + " {n++} END{exit (n!=0)}' /proc/self/mountinfo; then printf 'other_luci_mounts=no\\n'; else printf 'other_luci_mounts=yes\\n'; fi",
        "if awk '$5==\"/usr/lib/lua/luci/i18n\"||$5==\"/usr/lib/lua/luci/view/web/inc\" {n++} END{exit (n!=0)}' /proc/self/mountinfo; then printf 'shared_9ac_mountpoints=no\\n'; else printf 'shared_9ac_mountpoints=yes\\n'; fi",
        'tools=yes',
        'for x in uci cat awk stat sha256sum cp mount umount mkdir chmod chown; do command -v "$x" >/dev/null 2>&1 || tools=no; done',
        'printf "required_tools=%s\\n" "$tools"',
        'printf "END|'+PROTOCOL+'\\n"',
    ])
    return '\n'.join(script)

class Report:
    def __init__(self, flags: dict[str,str]):self.flags=flags
    def text(self, lang='ru') -> str:
        f=self.flags
        mounts=tuple(f['mount_'+k] for k in ('i18n','inc','index','apindex'))
        if any(v in ('foreign','multiple','unknown') for v in mounts) or f['owner']=='unknown':
            verdict='STOP_UNTRUSTED_MOUNT_OR_OWNER'
        elif f['owner']=='absent' and all(v=='none' for v in mounts):
            verdict='NO_V7_FILES_OR_MOUNTS_FOUND'
        elif f['owner']=='ours' and all(v=='none' for v in mounts):
            verdict='V7_RAM_DIR_PRESENT_NO_MOUNTS'
        elif f['owner']=='ours' and all(v=='ours' for v in mounts):
            verdict='ALL_FOUR_V7_MOUNTS_ACTIVE'
        else:
            verdict='PARTIAL_V7_MOUNTS_CHECK_BEFORE_ACTION'
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — v7 RAM state inspection',
            'protocol='+PROTOCOL,
            'state='+verdict,
            *(k+'='+f[k] for k in FIELDS),
            'read_only=YES','router_write=NONE',
            'private_file_contents_exported=NO','router_reboot=NO',
            'ssh_root_modified=NO','firewall_modified=NO',
            'xmir_modified=NO','trial_retry_authorized=NO','',
        ))

def inspect(session):
    try:
        rc,out,err=session.run(command(),timeout=25,limit=2048)
    except Exception:
        raise SafetyError('9AF FIX1: не удалось получить сведения о состоянии. Никаких повторных запусков.') from None
    if rc!=0 or err.strip():
        raise SafetyError('9AF FIX1: read-only проверка не завершилась; отказ без изменений.')
    lines=out.splitlines()
    if len(lines)!=len(FIELDS)+1 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('9AF FIX1: неожиданный формат отчёта; отказ без изменений.')
    flags={}
    for key,line in zip(FIELDS,lines[:-1]):
        prefix=key+'='
        if not line.startswith(prefix):
            raise SafetyError('9AF FIX1: нарушен порядок полей; отказ.')
        value=line[len(prefix):]
        if value not in ALLOWED[key]:
            raise SafetyError('9AF FIX1: неизвестная категория проверки; отказ.')
        flags[key]=value
    return Report(flags)
