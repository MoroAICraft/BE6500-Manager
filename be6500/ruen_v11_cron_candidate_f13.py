"""F13: read-only classification of the stock cron as a *deferred* locale start candidate.

This can never establish boot-time availability, reboot persistence, or an
independent recovery path. It does not read cron schedules or execute services.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from . import ruen_v11_etc_backing_f12 as f12

PROTOCOL = 'BE6500_RUEN_V11_CRON_CANDIDATE_F13'
FIELDS = ('cron_init_executable', 'cron_rc_registration', 'cron_binary_present',
          'cron_daemon_now', 'cron_dir_fstype', 'cron_dir_mount_mode',
          'cron_alias_identity', 'root_schedule_metadata')
ALLOWED = {
    'cron_init_executable': {'yes','no'},
    'cron_rc_registration': {'expected','absent','other'},
    'cron_binary_present': {'yes','no'},
    'cron_daemon_now': {'yes','no','unknown'},
    'cron_dir_fstype': {'ext4','ubifs','ramfs','tmpfs','overlay','squashfs','other','unknown'},
    'cron_dir_mount_mode': {'rw','ro','unknown'},
    'cron_alias_identity': {'same','different','unknown'},
    'root_schedule_metadata': {'regular','absent','symlink','other'},
}


def command() -> str:
    # No schedule contents, keys, private files, mount sources or raw paths sent
    # back to Manager. All shell outputs are closed categorical values.
    awk = r'''awk '
        function covers(t,m) {return m=="/" || t==m || index(t,m"/")==1}
        BEGIN {target="/etc/crontabs"}
        {if(covers(target,$2)) {
            size=length($2)
            if(size>best) {best=size; n=1; selected=NR; kind=$3; opt=$4}
            else if(size==best) n++
        }}
        END {
            if(n!=1) {print "cron_dir_fstype=unknown"; print "cron_dir_mount_mode=unknown"; exit}
            if(kind!="ext4" && kind!="ubifs" && kind!="ramfs" && kind!="tmpfs" && kind!="overlay" && kind!="squashfs") kind="other"
            ro=0; rw=0; parts=split(opt,option,",")
            for(j=1;j<=parts;j++) {if(option[j]=="ro") ro++; if(option[j]=="rw") rw++}
            mode="unknown"
            if(ro==1 && rw==0) mode="ro"
            if(rw==1 && ro==0) mode="rw"
            print "cron_dir_fstype=" kind
            print "cron_dir_mount_mode=" mode
        }
    ' /proc/mounts'''
    lines = [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -r /proc/mounts ] || exit 12',
        '[ -r /proc/1/comm ] || exit 13',
        'if [ -x /etc/init.d/cron ] && [ ! -L /etc/init.d/cron ]; then echo cron_init_executable=yes; else echo cron_init_executable=no; fi',
        'rc=absent',
        'if [ -L /etc/rc.d/S50cron ]; then',
        '  target=$(readlink /etc/rc.d/S50cron 2>/dev/null) || target=""',
        '  case "$target" in ../init.d/cron|/etc/init.d/cron) rc=expected;; *) rc=other;; esac',
        'elif [ -e /etc/rc.d/S50cron ]; then rc=other; fi',
        'printf "cron_rc_registration=%s\\n" "$rc"',
        'if [ -x /usr/sbin/crond ]; then echo cron_binary_present=yes; else echo cron_binary_present=no; fi',
        'alive=unknown',
        'if command -v pidof >/dev/null 2>&1; then',
        '  if pidof crond >/dev/null 2>&1; then alive=yes; else alive=no; fi',
        'fi',
        'printf "cron_daemon_now=%s\\n" "$alive"',
        awk,
        'same=unknown',
        'if [ -d /etc/crontabs ] && [ ! -L /etc/crontabs ] && [ -d /data/etc/crontabs ] && [ ! -L /data/etc/crontabs ]; then',
        '  a=$(stat -c %d:%i /etc/crontabs 2>/dev/null) || a=""',
        '  b=$(stat -c %d:%i /data/etc/crontabs 2>/dev/null) || b=""',
        '  if [ -n "$a" ] && [ -n "$b" ]; then if [ "$a" = "$b" ]; then same=same; else same=different; fi; fi',
        'fi',
        'printf "cron_alias_identity=%s\\n" "$same"',
        'meta=absent',
        'if [ -L /etc/crontabs/root ]; then meta=symlink',
        'elif [ -f /etc/crontabs/root ]; then meta=regular',
        'elif [ -e /etc/crontabs/root ]; then meta=other; fi',
        'printf "root_schedule_metadata=%s\\n" "$meta"',
        f'printf "END|{PROTOCOL}\\n"',
    ]
    script='\n'.join(lines)
    if len(script.encode()) > 8500:
        raise AssertionError('F13 command length')
    return script


def parse(raw: str) -> dict[str,str]:
    if not isinstance(raw,str) or len(raw)>800:
        raise SafetyError('F13: недопустимый объём ответа; без изменений.')
    rows=raw.splitlines()
    if len(rows)!=len(FIELDS)+1 or rows[-1]!='END|'+PROTOCOL:
        raise SafetyError('F13: неполные признаки cron; без изменений.')
    result={}
    for key, line in zip(FIELDS,rows[:-1]):
        prefix=key+'='
        if not line.startswith(prefix) or line[len(prefix):] not in ALLOWED[key]:
            raise SafetyError('F13: неизвестные или приватные поля; без изменений.')
        result[key]=line[len(prefix):]
    return result


def classify(f:dict[str,str]) -> str:
    if (f['cron_init_executable']=='yes' and f['cron_rc_registration']=='expected' and
        f['cron_binary_present']=='yes' and f['cron_daemon_now']=='yes' and
        f['cron_dir_fstype']=='ext4' and f['cron_dir_mount_mode']=='rw' and
        f['cron_alias_identity']=='same' and f['root_schedule_metadata']=='regular'):
        return 'DEFERRED_CRON_STATIC_CANDIDATE_NOT_INSTALLABLE'
    return 'CRON_START_CANDIDATE_NOT_CONFIRMED'


@dataclass(frozen=True)
class Report:
    facts:dict[str,str]
    f12_state:str
    def text(self,lang='ru'):
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — RU/EN v11 deferred cron candidate (read only)',
            'protocol='+PROTOCOL,
            'state='+classify(self.facts),
            'f12_state='+self.f12_state,
            'current_v11_trial=ALL_FIVE_OWNED_RAM_MOUNTS_VERIFIED',
            *(k+'='+self.facts[k] for k in FIELDS),
            'cron_contents_read=NO',
            'cron_task_execution=NOT_TESTED',
            'cron_scheduling_after_boot=NOT_PROVEN',
            'cron_survival_after_reboot=NOT_PROVEN',
            'cron_starts_after_firewall=STATIC_ONLY',
            'early_boot_failure_recovery=NOT_AVAILABLE_VIA_CRON',
            'independent_rollback=NOT_PROVEN',
            'locale_autostart_installed=NO',
            'persistent_write_authorized=NO',
            'router_write=NONE',
            'router_reboot=NO',
            'running_v11_modified=NO',
            'ssh_root_modified=NO',
            'firewall_modified=NO',
            'private_contents_exported=NO',''))


def _require_f12(parent):
    if f12.classify(parent.facts) != 'ETC_RAM_BACKED_RC_NOT_PERSISTENT':
        raise SafetyError('F13: F12 не подтвердил RAM-хранение /etc; без изменений.')
    if any(parent.facts.get(k)!='ramfs' for k in ('etc_fstype','init_fstype','rc_fstype')):
        raise SafetyError('F13: источники /etc не совпали с F12; без изменений.')
    if any(parent.facts.get(k)!='yes' for k in ('init_shares_etc_mount','rc_shares_etc_mount')):
        raise SafetyError('F13: каталоги rc не соответствуют F12; без изменений.')


def inspect(session):
    parent=f12.inspect(session)
    _require_f12(parent)
    def read():
        try:
            code,out,err=session.run(command(),timeout=30,limit=1000)
        except Exception:
            raise SafetyError('F13: чтение сведений о cron не завершено; без изменений.') from None
        if code!=0 or err.strip():
            raise SafetyError('F13: ошибка чтения cron; без изменений.')
        return parse(out)
    first=read()
    second=read()
    if first!=second:
        raise SafetyError('F13: признаки cron изменились между чтениями; без изменений.')
    after=f12.inspect(session)
    _require_f12(after)
    if after.facts!=parent.facts:
        raise SafetyError('F13: изменились монтирования /etc; без изменений.')
    return Report(first,'ETC_RAM_BACKED_RC_NOT_PERSISTENT')
