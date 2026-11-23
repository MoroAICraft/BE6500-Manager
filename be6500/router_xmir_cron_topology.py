"""9U: explain the 9T mount predicate. Strictly read-only, categorical output."""
from dataclasses import dataclass
from .core import SafetyError
from .router_xmir_boot_candidate import inspect_boot_candidate

PROTOCOL = 'XMIR_CRON_TOPOLOGY_9U'
COUNTS = ('absent', 'single', 'multiple')
TYPES = ('ubifs', 'ramfs', 'tmpfs', 'overlay', 'squashfs', 'rootfs', 'other', 'unknown')
MODES = ('rw', 'ro', 'unknown')
COMPARE = ('yes', 'no', 'unknown')
FIELDS = {
    'data_count': COUNTS, 'etc_count': COUNTS, 'crontabs_count': COUNTS,
    'data_fs': TYPES, 'etc_fs': TYPES, 'crontabs_fs': TYPES,
    'data_mount_mode': MODES, 'data_super_mode': MODES,
    'crontabs_mount_mode': MODES, 'crontabs_super_mode': MODES,
    'same_mount_device': COMPARE, 'expected_mount_root': COMPARE,
    'old_extra_mounts': ('yes', 'no'), 'other_covering_mounts': ('yes', 'no'),
    'old_mount_predicate': ('yes', 'no'),
}
# Do not transmit any source path, device ID, mount ID, inode, or schedule data.
AWK = r'''
function count(n) { return n==0 ? "absent" : n==1 ? "single" : "multiple" }
function fs(v) { return v~/^(ubifs|ramfs|tmpfs|overlay|squashfs|rootfs)$/ ? v : "other" }
function mode(v, a,b) { a=("," v ",")~/,rw,/; b=("," v ",")~/,ro,/; return a&&!b ? "rw" : b&&!a ? "ro" : "unknown" }
function yn(v) { return v ? "yes" : "no" }
function put(k,v) { print k "|" v }
{
 for(i=7;i<=NF;i++) if($i=="-") break
 if(i+3>NF) { bad=1; next }
 if($5=="/data") { d++; dd=$3; dr=$4; df=fs($(i+1)); dm=mode($6); ds=mode($(i+3)) }
 if($5=="/etc") { e++; ef=fs($(i+1)) }
 if($5=="/etc/crontabs") { c++; cd=$3; cr=$4; cf=fs($(i+1)); cm=mode($6); cs=mode($(i+3)) }
 if($5=="/etc/crontabs/root" || $5=="/data/etc/crontabs" || $5=="/data/etc/crontabs/root") extra++
 if($5=="/data/etc" || index($5,"/etc/crontabs/")==1 || index($5,"/data/etc/crontabs/")==1) cover++
}
END {
 if(bad || NR==0) exit 13
 same="unknown"; expected="unknown"
 if(d==1 && c==1) { same=yn(dd==cd); sub(/\/$/,"",dr); expected=yn(cr==dr "/etc/crontabs") }
 print "BEGIN|XMIR_CRON_TOPOLOGY_9U"
 put("data_count",count(d)); put("etc_count",count(e)); put("crontabs_count",count(c))
 put("data_fs",d==1?df:"unknown"); put("etc_fs",e==1?ef:"unknown"); put("crontabs_fs",c==1?cf:"unknown")
 put("data_mount_mode",d==1?dm:"unknown"); put("data_super_mode",d==1?ds:"unknown")
 put("crontabs_mount_mode",c==1?cm:"unknown"); put("crontabs_super_mode",c==1?cs:"unknown")
 put("same_mount_device",same); put("expected_mount_root",expected)
 put("old_extra_mounts",yn(extra)); put("other_covering_mounts",yn(cover))
 put("old_mount_predicate",yn(d==1 && c==1 && e==1 && !extra && df=="ubifs" && cf=="ubifs" && dm=="rw" && ds=="rw" && cm=="rw" && cs=="rw" && (ef=="tmpfs" || ef=="ramfs") && same=="yes" && expected=="yes"))
 print "END|XMIR_CRON_TOPOLOGY_9U"
}
'''

def build_command():
    return '[ "$(id -u)" = 0 ] || exit 11\ncommand -v awk >/dev/null 2>&1 || exit 12\nawk '+"'"+AWK+"' /proc/self/mountinfo\n"

def parse_reply(raw):
    if not isinstance(raw, str) or len(raw)>2048:
        raise SafetyError('9U: invalid reply')
    rows=raw.splitlines()
    if len(rows)!=len(FIELDS)+2 or rows[0]!='BEGIN|'+PROTOCOL or rows[-1]!='END|'+PROTOCOL:
        raise SafetyError('9U: incomplete reply')
    result=[]
    for (key, allowed), row in zip(FIELDS.items(),rows[1:-1]):
        parts=row.split('|')
        if len(parts)!=2 or parts[0]!=key or parts[1] not in allowed:
            raise SafetyError('9U: unexpected reply')
        result.append(tuple(parts))
    return tuple(result)

@dataclass(frozen=True)
class TopologyReport:
    baseline: object
    states: tuple
    def text(self, lang='ru'):
        return '\n'.join(['BE6500 RN02 / 1.0.64 — 9U READ ONLY','protocol='+PROTOCOL,
            *[f'{k}={v}' for k,v in self.baseline.states],
            *[f'{k}={v}' for k,v in self.states],
            'cron_job_execution=NOT_TESTED','power_loss_recovery=NOT_PROVEN',
            'independent_recovery=NOT_PROVEN','schedule_contents_exported=NO',
            'mount_source_paths_exported=NO','device_ids_exported=NO',
            'router_write=NONE','router_reboot=NONE','cleanup_authorized=NO','rollback_ready=NO',''])

def inspect_cron_topology(session, verified_web=None):
    before=inspect_boot_candidate(session, verified_web=verified_web)
    cmd=build_command()
    def read():
        try: rc,out,err=session.run(cmd, timeout=30, limit=2048)
        except Exception: raise SafetyError('9U: SSH read failed') from None
        if rc!=0 or err.strip(): raise SafetyError('9U: read rejected')
        return parse_reply(out)
    first=read()
    after=inspect_boot_candidate(session, verified_web=verified_web)
    if first!=read() or before!=after:
        raise SafetyError('9U: evidence changed during audit')
    if dict(before.states)['persistent_crontabs']!=dict(first)['old_mount_predicate']:
        raise SafetyError('9U: old mount predicate disagrees; cannot confirm topology')
    return TopologyReport(before,first)
