"""9W — read-only classify alias discrepancies reported by 9V.

Only stat() metadata (device/inode) is used locally for comparisons. Never
emit identifiers, mount sources, folder names or schedule contents to the host.
"""
from dataclasses import dataclass
from .core import SafetyError
from .router_xmir_secure_cron import inspect_secure_cron

PROTOCOL = 'XMIR_SECURE_ALIASES_9W'
PATH_KEYS = ('src_cron','data_cron','live_cron','src_config','data_config','live_config')
PAIR_KEYS = ('src_data_cron','data_live_cron','src_live_cron',
             'src_data_config','data_live_config','src_live_config')
ALL_KEYS = PATH_KEYS + PAIR_KEYS
PATH_STATES = ('ok','absent','symlink','ancestor_symlink','parent_absent',
               'not_directory','stat_failed','unstable')
PAIR_STATES = ('same','different','incomparable','unstable')


def build_command():
    # Explicit path allowlist: no input strings are interpolated from users.
    return r'''[ "$(id -u)" = 0 ] || exit 11
command -v stat >/dev/null 2>&1 || exit 12
printf 'BEGIN|XMIR_SECURE_ALIASES_9W\n'
path_state() {
 p=$1
 d=${p%/*}
 while [ -n "$d" ]; do
  if [ -L "$d" ]; then echo ancestor_symlink; return; fi
  if [ ! -d "$d" ]; then echo parent_absent; return; fi
  d=${d%/*}
 done
 if [ -L "$p" ]; then echo symlink; return; fi
 if [ ! -e "$p" ]; then echo absent; return; fi
 if [ ! -d "$p" ]; then echo not_directory; return; fi
 a=$(stat -c '%d:%i' "$p" 2>/dev/null) || { echo stat_failed; return; }
 b=$(stat -c '%d:%i' "$p" 2>/dev/null) || { echo stat_failed; return; }
 if [ -z "$a" ] || [ "$a" != "$b" ]; then echo unstable; else echo ok; fi
}
compare() {
 x=$1; y=$2; sx=$3; sy=$4
 if [ "$sx" != ok ] || [ "$sy" != ok ]; then echo incomparable; return; fi
 a=$(stat -c '%d:%i' "$x" 2>/dev/null) || { echo incomparable; return; }
 b=$(stat -c '%d:%i' "$y" 2>/dev/null) || { echo incomparable; return; }
 c=$(stat -c '%d:%i' "$x" 2>/dev/null) || { echo incomparable; return; }
 d=$(stat -c '%d:%i' "$y" 2>/dev/null) || { echo incomparable; return; }
 if [ -z "$a" ] || [ -z "$b" ] || [ "$a" != "$c" ] || [ "$b" != "$d" ]; then echo unstable; return; fi
 if [ "$a" = "$b" ]; then echo same; else echo different; fi
}
s1=$(path_state /tmp/sec_cfg/etc/crontabs)
s2=$(path_state /data/etc/crontabs)
s3=$(path_state /etc/crontabs)
s4=$(path_state /tmp/sec_cfg/etc/config)
s5=$(path_state /data/etc/config)
s6=$(path_state /etc/config)
printf 'src_cron|%s\ndata_cron|%s\nlive_cron|%s\nsrc_config|%s\ndata_config|%s\nlive_config|%s\n' "$s1" "$s2" "$s3" "$s4" "$s5" "$s6"
t1=$(compare /tmp/sec_cfg/etc/crontabs /data/etc/crontabs "$s1" "$s2")
t2=$(compare /data/etc/crontabs /etc/crontabs "$s2" "$s3")
t3=$(compare /tmp/sec_cfg/etc/crontabs /etc/crontabs "$s1" "$s3")
t4=$(compare /tmp/sec_cfg/etc/config /data/etc/config "$s4" "$s5")
t5=$(compare /data/etc/config /etc/config "$s5" "$s6")
t6=$(compare /tmp/sec_cfg/etc/config /etc/config "$s4" "$s6")
printf 'src_data_cron|%s\ndata_live_cron|%s\nsrc_live_cron|%s\nsrc_data_config|%s\ndata_live_config|%s\nsrc_live_config|%s\n' "$t1" "$t2" "$t3" "$t4" "$t5" "$t6"
printf 'END|XMIR_SECURE_ALIASES_9W\n'
'''


def parse_reply(raw):
    if not isinstance(raw,str) or len(raw)>1024:
        raise SafetyError('9W: invalid reply')
    lines = raw.splitlines()
    if (len(lines)!=len(ALL_KEYS)+2 or lines[0]!='BEGIN|'+PROTOCOL
            or lines[-1]!='END|'+PROTOCOL):
        raise SafetyError('9W: incomplete reply')
    pairs=[]
    for i,(k,line) in enumerate(zip(ALL_KEYS,lines[1:-1])):
        parts=line.split('|')
        if len(parts)!=2 or parts[0]!=k or parts[1] not in (PATH_STATES if i<len(PATH_KEYS) else PAIR_STATES):
            raise SafetyError('9W: unexpected field')
        pairs.append(tuple(parts))
    return tuple(pairs)


@dataclass(frozen=True)
class SecureAliasesReport:
    baseline: object
    states: tuple

    def text(self, lang='ru'):
        states=dict(self.states)
        baseline=dict(self.baseline.states)
        agreed = all(states[k]=='same' for k in ('data_live_cron','data_live_config'))
        source_agreed = all(states[k]=='same' for k in ('src_data_cron','src_data_config'))
        # The 9V original topology checks remain unchanged; no upgrade to a
        # persistence guarantee is allowed on the basis of alias checks.
        return '\n'.join([
            'BE6500 RN02 / 1.0.64 — 9W READ ONLY',
            'protocol='+PROTOCOL,
            'baseline_9v='+('SECURE_MOUNTS_REPORTED' if baseline.get('secure_mount_chain')=='yes' else 'MOUNTS_NOT_CONFIRMED'),
            *[f'{k}={v}' for k,v in self.states],
            'data_to_live_aliases='+('MATCH' if agreed else 'NOT_CONFIRMED'),
            'source_to_data_aliases='+('MATCH' if source_agreed else 'NOT_CONFIRMED'),
            'crontab_persistence=NOT_TESTED',
            'cron_job_execution=NOT_TESTED',
            'power_loss_recovery=NOT_PROVEN',
            'independent_recovery=NOT_PROVEN',
            'inode_numbers_exported=NO',
            'schedule_contents_exported=NO',
            'mount_source_paths_exported=NO',
            'device_ids_exported=NO',
            'router_write=NONE',
            'router_reboot=NONE',
            'cleanup_authorized=NO',
            'rollback_ready=NO',''])


def inspect_secure_aliases(session, verified_web=None):
    before=inspect_secure_cron(session, verified_web=verified_web)
    cmd=build_command()
    if len(cmd.encode('ascii'))>4100:
        raise SafetyError('9W: command too large')
    def read():
        try: rc,out,err=session.run(cmd,timeout=35,limit=1024)
        except Exception: raise SafetyError('9W: SSH read failed') from None
        if rc!=0 or err.strip(): raise SafetyError('9W: read rejected')
        return parse_reply(out)
    first=read()
    after=inspect_secure_cron(session, verified_web=verified_web)
    if before!=after or first!=read():
        raise SafetyError('9W: evidence changed during audit')
    return SecureAliasesReport(before,first)
