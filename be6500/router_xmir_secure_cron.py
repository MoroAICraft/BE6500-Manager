"""9V: verify stock secure config topology, only metadata. No crypto commands."""
from dataclasses import dataclass
from .core import SafetyError
from .router_xmir_boot_candidate import inspect_boot_candidate

PROTOCOL='XMIR_SECURE_CRON_9V'
SCRIPT_HASH='5ba088208b9699fafab50fd1f37f1af857f917ecfda95882057fdc9b49659db5'
KEYS=('secure_preinit_stock','secure_mount_chain','secure_mapper_name','volume_regular_on_data','cron_directory_identity','config_directory_identity','volume_loop_backing')
# Output of AWK is consumed locally by shell, never sent to host. Correct only for the
# stock mount graph, fail closed for duplicates, ambiguous parent or file mounts.
AWK=r'''
function rw(v) { return ("," v ",") ~ /,rw,/ && ("," v ",") !~ /,ro,/ }
function put(p,t,r) { return n[p]==1 && fs[p]==t && root[p]==r && writable[p] }
{
 p=$5
 if(p=="/data" || p=="/etc" || p=="/tmp/sec_cfg/etc" || p=="/data/etc" || p=="/etc/crontabs" || p=="/etc/config") {
  for(i=7;i<=NF;i++) if($i=="-") break
  if(i+3>NF) { bad=1; next }
  n[p]++; dev[p]=$3; root[p]=$4; fs[p]=$(i+1); writable[p]=rw($6)&&rw($(i+3))
 }
 if(p=="/data/sec_cfg" || p=="/data/sec_cfg/data.vol" || p=="/data/etc/crontabs" || p=="/data/etc/config" || p=="/etc/crontabs/root" || p=="/data/etc/crontabs/root" || p=="/tmp/sec_cfg/etc/crontabs" || p=="/tmp/sec_cfg/etc/crontabs/root" || p=="/tmp/sec_cfg/etc/config" || p=="/etc/config/firewall" || p=="/data/etc/config/firewall") bad=1
}
END {
 a="/tmp/sec_cfg/etc"; b="/data/etc"; c="/etc/crontabs"; f="/etc/config"; d="/data"; e="/etc"
 if(!bad && NR>0 && put(d,"ubifs","/") && n[e]==1 && (fs[e]=="ramfs" || fs[e]=="tmpfs") && put(a,"ext4","/") && put(b,"ext4","/") && put(c,"ext4","/crontabs") && put(f,"ext4","/config") && dev[a]==dev[b] && dev[a]==dev[c] && dev[a]==dev[f] && dev[a]!=dev[d] && dev[a]~/^[0-9]+:[0-9]+$/) print dev[a]
}
'''

def build_command():
    cmd=r'''[ "$(id -u)" = 0 ] || exit 11
for tool in sha256sum stat awk; do command -v "$tool" >/dev/null 2>&1 || exit 12; done
printf 'BEGIN|XMIR_SECURE_CRON_9V\n'
check() { k=$1; shift; if "$@"; then v=yes; else v=no; fi; printf '%s|%s\n' "$k" "$v"; }
parents() { p=${1%/*}; while [ -n "$p" ]; do [ -d "$p" ] && [ ! -L "$p" ] || return 1; p=${p%/*}; done; }
regular() { [ -f "$1" ] && [ ! -L "$1" ] && parents "$1"; }
stock() { regular /lib/preinit/89_mount_sec_cfg || return 1; h=$(sha256sum /lib/preinit/89_mount_sec_cfg 2>/dev/null) || return 1; [ "${h%% *}" = '__HASH__' ]; }
check secure_preinit_stock stock
'''.replace('__HASH__',SCRIPT_HASH)
    cmd+='dev=$(awk '+"'"+AWK+"' /proc/self/mountinfo 2>/dev/null) || exit 13\n"
    cmd+=r'''chain() { [ -n "$dev" ]; }
check secure_mount_chain chain
mapper() { case "$dev" in ''|*[!0-9:]*) return 1;; esac; [ -r "/sys/dev/block/$dev/dm/name" ] || return 1; IFS= read -r n < "/sys/dev/block/$dev/dm/name" || return 1; [ "$n" = sec_cfg ]; }
check secure_mapper_name mapper
volume() { regular /data/sec_cfg/data.vol && [ -s /data/sec_cfg/data.vol ] || return 1; a=$(stat -c %d /data/sec_cfg/data.vol 2>/dev/null) || return 1; b=$(stat -c %d /data 2>/dev/null) || return 1; [ -n "$a" ] && [ "$a" = "$b" ]; }
check volume_regular_on_data volume
same_dirs() { a=; for p in "$@"; do [ -d "$p" ] && [ ! -L "$p" ] && parents "$p" || return 1; b=$(stat -c '%d:%i' "$p" 2>/dev/null) || return 1; [ -n "$b" ] || return 1; if [ -z "$a" ]; then a=$b; else [ "$a" = "$b" ] || return 1; fi; done; }
check cron_directory_identity same_dirs /tmp/sec_cfg/etc/crontabs /data/etc/crontabs /etc/crontabs
check config_directory_identity same_dirs /tmp/sec_cfg/etc/config /data/etc/config /etc/config
backing() { mapper || return 1; set -- /sys/dev/block/"$dev"/slaves/*; [ "$#" = 1 ] && [ -e "$1" ] || return 1; l=${1##*/}; case "$l" in loop[0-9]*) ;; *) return 1;; esac; case "${l#loop}" in *[!0-9]*) return 1;; esac; [ -r "/sys/class/block/$l/loop/backing_file" ] || return 1; IFS= read -r p < "/sys/class/block/$l/loop/backing_file" || return 1; [ "$p" = /data/sec_cfg/data.vol ]; }
check volume_loop_backing backing
printf 'END|XMIR_SECURE_CRON_9V\n'
'''
    if len(cmd.encode('ascii'))>4100: raise RuntimeError('9V command budget')
    return cmd

def parse_reply(raw):
    if not isinstance(raw,str) or len(raw)>1024: raise SafetyError('9V: invalid reply')
    rows=raw.splitlines()
    if len(rows)!=len(KEYS)+2 or rows[0]!='BEGIN|'+PROTOCOL or rows[-1]!='END|'+PROTOCOL: raise SafetyError('9V: incomplete reply')
    pairs=[]
    for k,line in zip(KEYS,rows[1:-1]):
        parts=line.split('|')
        if len(parts)!=2 or parts[0]!=k or parts[1] not in ('yes','no'): raise SafetyError('9V: unexpected reply')
        pairs.append(tuple(parts))
    return tuple(pairs)

@dataclass(frozen=True)
class SecureCronReport:
    baseline: object
    states: tuple
    def text(self,lang='ru'):
        base=dict(self.baseline.states); state=dict(self.states)
        base_ok=all(v=='yes' for k,v in base.items() if k!='persistent_crontabs')
        ok=base_ok and base.get('persistent_crontabs')=='no' and all(v=='yes' for v in state.values())
        return '\n'.join(['BE6500 RN02 / 1.0.64 — 9V READ ONLY','protocol='+PROTOCOL,*[f'{k}={v}' for k,v in self.baseline.states],*[f'{k}={v}' for k,v in self.states], 'secure_cron_topology='+('METADATA_CONSISTENT' if ok else 'NOT_CONFIRMED'),'cron_job_execution=NOT_TESTED','power_loss_recovery=NOT_PROVEN','independent_recovery=NOT_PROVEN','volume_contents_read=NO','keys_read=NO','schedule_contents_exported=NO','device_ids_exported=NO','router_write=NONE','router_reboot=NONE','cleanup_authorized=NO','rollback_ready=NO',''])

def inspect_secure_cron(session,verified_web=None):
    before=inspect_boot_candidate(session,verified_web=verified_web)
    cmd=build_command()
    def read():
        try: rc,out,err=session.run(cmd,timeout=30,limit=1024)
        except Exception: raise SafetyError('9V: SSH read failed') from None
        if rc!=0 or err.strip(): raise SafetyError('9V: read rejected')
        return parse_reply(out)
    first=read(); after=inspect_boot_candidate(session,verified_web=verified_web)
    if first!=read() or before!=after: raise SafetyError('9V: evidence changed during audit')
    return SecureCronReport(before,first)
