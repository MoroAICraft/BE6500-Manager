"""9T: read-only audit of stock cron boot candidate. No scheduling or recovery code."""
from dataclasses import dataclass
from .core import SafetyError
from .router_xmir_uci import inspect_uci
from .router_xmir_uci_backup import _gate

PROTOCOL='XMIR_BOOT_CANDIDATE_9T'
STOCK=(
 ('preinit_conf','/lib/preinit/00_preinit.conf','b797ba71fd1d4239017ebd7b865d08284e87d964af70e2ad9aa5624291805e85'),
 ('preinit_bind','/lib/preinit/90_mount_bind_etc','a12686fbeb7f45c4b298fe06e1d0d7d15139a62a1a7faff55fde022ec0124a61'),
 ('cron_init','/etc/init.d/cron','efd3ba0b38246cecc2d38b9604b86ee6bc2bc96eb83bd1b48c54de5d166e9094'),
 ('busybox','/bin/busybox','a0db9bf0ff3904dac446dcb9de57e5ec5c0a6f732576dc995651894ccf403055'),
)
KEYS=tuple(k for k,_,_ in STOCK)+('cron_boot_link','cron_binary_link','persistent_crontabs','directory_identity','root_schedule_metadata','cron_process')

def build_command():
    cmd=r'''[ "$(id -u)" = 0 ] || exit 11
for tool in sha256sum stat awk readlink pidof; do command -v "$tool" >/dev/null 2>&1 || exit 12; done
printf 'BEGIN|XMIR_BOOT_CANDIDATE_9T\n'
check() { k=$1; shift; if "$@"; then v=yes; else v=no; fi; printf '%s|%s\n' "$k" "$v"; }
regular() { p=$1; [ -f "$p" ] && [ ! -L "$p" ] || return 1; d=${p%/*}; while [ -n "$d" ]; do [ -d "$d" ] && [ ! -L "$d" ] || return 1; d=${d%/*}; done; }
digest() { regular "$1" || return 1; h=$(sha256sum "$1" 2>/dev/null) || return 1; [ "${h%% *}" = "$2" ]; }
link_is() { [ -L "$1" ] && [ "$(readlink "$1" 2>/dev/null)" = "$2" ]; }
'''
    cmd+=''.join(f"check {k} digest '{p}' '{h}'\n" for k,p,h in STOCK)
    cmd+=r'''check cron_boot_link link_is /etc/rc.d/S50cron ../init.d/cron
check cron_binary_link link_is /usr/sbin/crond ../../bin/busybox
mounts_ok() { awk '
function rw(v) { return ("," v ",") ~ /,rw,/ }
$5=="/data" || $5=="/etc/crontabs" || $5=="/etc" {
 for(i=7;i<=NF;i++) if($i=="-") break
 if($5=="/data") { d++; dd=$3; dr=$4; dok=($(i+1)=="ubifs" && rw($6) && rw($(i+3))) }
 if($5=="/etc/crontabs") { c++; cd=$3; cr=$4; cok=($(i+1)=="ubifs" && rw($6) && rw($(i+3))) }
 if($5=="/etc") { e++; eok=($(i+1)=="ramfs" || $(i+1)=="tmpfs") }
}
$5=="/etc/crontabs/root" || $5=="/data/etc/crontabs" || $5=="/data/etc/crontabs/root" { extra++ }
END { sub(/\/$/,"",dr); exit !(d==1 && c==1 && e==1 && !extra && dok && cok && eok && dd==cd && cr==dr "/etc/crontabs") }
' /proc/self/mountinfo 2>/dev/null; }
check persistent_crontabs mounts_ok
identity() { for p in /etc /etc/crontabs /data /data/etc /data/etc/crontabs; do [ -d "$p" ] && [ ! -L "$p" ] || return 1; done; a=$(stat -c '%d:%i' /etc/crontabs 2>/dev/null) || return 1; b=$(stat -c '%d:%i' /data/etc/crontabs 2>/dev/null) || return 1; [ -n "$a" ] && [ "$a" = "$b" ]; }
check directory_identity identity
root_meta() { regular /etc/crontabs/root && regular /data/etc/crontabs/root || return 1; a=$(stat -c '%d:%i:%u:%g:%a:%h' /etc/crontabs/root 2>/dev/null) || return 1; b=$(stat -c '%d:%i:%u:%g:%a:%h' /data/etc/crontabs/root 2>/dev/null) || return 1; [ "$a" = "$b" ] || return 1; case "$a" in *:0:0:600:1|*:0:0:644:1) return 0;; esac; return 1; }
check root_schedule_metadata root_meta
cron_running() { for n in $(pidof crond 2>/dev/null); do case "$n" in ''|*[!0-9]*) continue;; esac; p=$(readlink "/proc/$n/exe" 2>/dev/null) || continue; [ "$p" = /bin/busybox ] && return 0; done; return 1; }
check cron_process cron_running
printf 'END|XMIR_BOOT_CANDIDATE_9T\n'
'''
    if len(cmd.encode('ascii'))>4100: raise RuntimeError('9T command budget')
    return cmd

@dataclass(frozen=True)
class BootReport:
    states: tuple
    def text(self,lang='ru'):
        return '\n'.join(['BE6500 RN02 / 1.0.64 — 9T READ ONLY','protocol='+PROTOCOL,*[f'{k}={v}' for k,v in self.states], 'cron_candidate='+('METADATA_CONSISTENT' if all(v=='yes' for _,v in self.states) else 'NOT_CONFIRMED'), 'cron_job_execution=NOT_TESTED','power_loss_recovery=NOT_PROVEN','independent_recovery=NOT_PROVEN','schedule_contents_exported=NO','router_write=NONE','router_reboot=NONE','cleanup_authorized=NO','rollback_ready=NO',''])

def parse_reply(raw):
    if not isinstance(raw,str) or len(raw)>1024: raise SafetyError('9T: invalid reply')
    rows=raw.splitlines()
    if len(rows)!=len(KEYS)+2 or rows[0]!='BEGIN|'+PROTOCOL or rows[-1]!='END|'+PROTOCOL: raise SafetyError('9T: incomplete reply')
    result=[]
    for k,line in zip(KEYS,rows[1:-1]):
        parts=line.split('|')
        if len(parts)!=2 or parts[0]!=k or parts[1] not in ('yes','no'): raise SafetyError('9T: unexpected reply')
        result.append(tuple(parts))
    return BootReport(tuple(result))

def inspect_boot_candidate(session, verified_web=None):
    before=inspect_uci(session,verified_web=verified_web); _gate(before)
    cmd=build_command()
    def read():
        try: rc,out,err=session.run(cmd,timeout=45,limit=1024)
        except Exception: raise SafetyError('9T: SSH read failed') from None
        if rc!=0 or err.strip(): raise SafetyError('9T: read rejected')
        return parse_reply(out)
    first=read(); after=inspect_uci(session,verified_web=verified_web); _gate(after)
    if before!=after or first!=read(): raise SafetyError('9T: evidence changed during audit')
    return first
