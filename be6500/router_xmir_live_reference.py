"""9R: compare current firewall files and exact 9L backup, read only.
No config contents or hashes returned by the router, no service execution.
Matching bytes is not a runtime test or an independent recovery mechanism.
"""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from .core import SafetyError
from .router_xmir_offline_rehearsal import _open_checked_zip, _json_exact, PINNED_ZIP_9G_SHA256
from .router_xmir_uci import inspect_uci
from .router_xmir_uci_backup import _gate

PROTOCOL = 'XMIR_LIVE_REFERENCE_9R'
PINNED_9L = '4770634e0a9605b472ef320421dc74e75d8158189e47b052d3591ca07caf2492'
STOCK = (
 ('fw3','/sbin/fw3','549e0526a388d0e55f72bae2f8a57f90ef97e250da9268cf9728173443c33a94'),
 ('firewall_init','/etc/init.d/firewall','5a786ce53657659fc0e27e58da496231fd87786091b1f1a2b390c3991c994089'),
 ('firewall_hotplug','/etc/hotplug.d/iface/20-firewall','efd17ce6ee4e5df5f8992eda4647c9b03e220b2c374749b1d33598f54cf85029'),
 ('firewall_cpp','/etc/init.d/firewall_cpp','5c375b620d7c7bda3f6e253a02421e8603849faec52c0f279be93a7ff2b23f85'),
 ('firewall_user','/etc/firewall.user','8d6af209530a681b177974b1a9eba37dd27be15c40a64d0f6288699547051d60'),
)
SCOPE = ('luci','firewall')
H = re.compile(r'[0-9a-f]{64}\Z')
ATTR = re.compile(r'[0-7]{3,4}:[0-9]{1,10}:[0-9]{1,10}:[0-9]{1,6}\Z')
STATES = ('match','mismatch','absent','unsafe','unstable','unreadable')
KEYS = tuple(k for k,_,_ in STOCK) + tuple('uci_'+k for k in SCOPE)


def load_9l(path):
    """Only exact owner's 9L bytes. Return digests/attributes, not contents."""
    try:
        with_zip, raw = _open_checked_zip(Path(path), 1048576, {'manifest.json','configs/luci.bin','configs/firewall.bin'})
        with with_zip as z:
            if hashlib.sha256(raw).hexdigest() != PINNED_9L:
                raise ValueError()
            m = _json_exact(z,'manifest.json',16384)
            expected = {'protocol':'XMIR_FULL_UCI_9L','model':'RN02','firmware':'1.0.64','router_write':'NONE','cleanup_authorized':'NO','rollback_ready':'NO','source_9g_sha256':PINNED_ZIP_9G_SHA256}
            if any(m.get(k)!=v for k,v in expected.items()): raise ValueError()
            records = m['files']
            if len(records)!=2 or {r['key'] for r in records}!=set(SCOPE): raise ValueError()
            result=[]
            for k in SCOPE:
                r=next(r for r in records if r['key']==k)
                name='configs/'+k+'.bin'; data=z.read(name)
                if (r['source']!='/etc/config/'+k or r['archive_name']!=name or type(r['size']) is not int or not 0<len(data)<=262144 or r['size']!=len(data) or hashlib.sha256(data).hexdigest()!=r['sha256'] or not isinstance(r['mode'],str) or not re.fullmatch(r'[0-7]{3,4}',r['mode']) or any(type(r[x]) is not int or not 0<=r[x]<2**32 for x in ('uid','gid'))): raise ValueError()
                result.append((k,r['sha256'],f"{r['mode']}:{r['uid']}:{r['gid']}:{r['size']}"))
            return tuple(result)
    except Exception:
        raise SafetyError('Этап 9R: приватный ZIP 9L не прошёл проверку; роутер не изменён.') from None


def build_command(refs):
    if tuple(k for k,_,_ in refs)!=SCOPE or not all(H.fullmatch(h) and ATTR.fullmatch(a) for _,h,a in refs):
        raise SafetyError('Этап 9R: неверные параметры сравнения.')
    lines=[
        '[ "$(id -u)" = 0 ] || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        'command -v stat >/dev/null 2>&1 || exit 13',
        'command -v uci >/dev/null 2>&1 || exit 14',
        'clean() { for pkg in luci firewall; do',
        ' x=$(uci -q changes "$pkg" 2>/dev/null) || exit 15',
        ' [ -z "$x" ] || exit 16; done; }',
        'clean',
        'probe() {',
        ' k=$1; p=$2; want=$3; attrs=$4; v=unsafe',
        ' d=${p%/*}; safe=yes',
        ' while [ -n "$d" ]; do',
        '  if [ -L "$d" ] || [ ! -d "$d" ]; then safe=no; break; fi',
        '  d=${d%/*}',
        ' done',
        ' if [ "$safe" = yes ] && [ ! -L "$p" ]; then',
        '  if [ ! -e "$p" ]; then v=absent',
        '  elif [ -f "$p" ] && [ -r "$p" ]; then',
        '   v=unreadable',
        '   if a=$(stat -c "%a:%u:%g:%s" "$p" 2>/dev/null); then',
        '    n=${a##*:}',
        '    case "$n" in ""|*[!0-9]*) exit 17;; esac',
        '    if [ "$n" -gt 0 ] && [ "$n" -le 1048576 ]; then',
        '     if h=$(sha256sum "$p" 2>/dev/null) && j=$(sha256sum "$p" 2>/dev/null) && b=$(stat -c "%a:%u:%g:%s" "$p" 2>/dev/null); then',
        '      h=${h%% *}; j=${j%% *}; v=mismatch',
        '      if [ "$h" != "$j" ] || [ "$a" != "$b" ] || [ -L "$p" ]; then v=unstable',
        '      elif [ "$h" = "$want" ] && { [ "$attrs" = - ] || [ "$a" = "$attrs" ]; }; then v=match; fi',
        '     fi',
        '    else v=unsafe; fi',
        '   fi',
        '  fi',
        ' fi',
        ' printf "FILE|%s|%s\\n" "$k" "$v"',
        '}',
        'printf "BEGIN|XMIR_LIVE_REFERENCE_9R\\n"',
    ]
    lines += [f"probe '{k}' '{p}' '{h}' '-'" for k,p,h in STOCK]
    lines += [f"probe 'uci_{k}' '/etc/config/{k}' '{h}' '{a}'" for k,h,a in refs]
    lines += ['clean','printf "END|XMIR_LIVE_REFERENCE_9R\\n"']
    result='\n'.join(lines)
    if len(result.encode('ascii'))>3800: raise RuntimeError('9R exec budget')
    return result


@dataclass(frozen=True)
class LiveReferenceReport:
    states: tuple
    def text(self,lang='ru'):
        states=dict(self.states)
        all_match=all(v=='match' for v in states.values())
        return '\n'.join([
            'BE6500 RN02 / 1.0.64 — 9R READ ONLY',
            'protocol='+PROTOCOL,'backup_9l=verified','preflight_9a_9d_9f=consistent',
            *[f'{k}={v}' for k,v in self.states],
            'all_references_match='+('YES' if all_match else 'NO'),
            'fw3_stock_static_evidence='+('APPLICABLE_TO_MATCHING_BINARY' if states['fw3']=='match' else 'NOT_CONFIRMED'),
            'firewall_runtime_semantics=NOT_TESTED_ON_ROUTER', 'independent_recovery=NOT_PROVEN',
            'router_write=NONE','router_reboot=NONE','file_contents_exported=NO',
            'cleanup_authorized=NO','rollback_ready=NO', ''])


def parse_reply(raw):
    if not isinstance(raw,str) or len(raw)>2048: raise SafetyError('Этап 9R: неверный ответ.')
    rows=raw.splitlines()
    if len(rows)!=len(KEYS)+2 or rows[0]!='BEGIN|'+PROTOCOL or rows[-1]!='END|'+PROTOCOL: raise SafetyError('Этап 9R: неполный ответ.')
    result=[]
    for k,row in zip(KEYS,rows[1:-1]):
        p=row.split('|')
        if len(p)!=3 or p[:2]!=['FILE',k] or p[2] not in STATES: raise SafetyError('Этап 9R: неизвестное поле ответа.')
        result.append((k,p[2]))
    return LiveReferenceReport(tuple(result))


def inspect_live_reference(session, archive, verified_web=None):
    refs=load_9l(archive)
    before=inspect_uci(session,verified_web=verified_web); _gate(before)
    cmd=build_command(refs)
    def read():
        try: rc,out,err=session.run(cmd,timeout=45,limit=2048)
        except Exception: raise SafetyError('Этап 9R: чтение SSH не завершено.') from None
        if rc!=0 or err.strip(): raise SafetyError('Этап 9R: чтение отклонено или прервано.')
        return parse_reply(out)
    first=read()
    after=inspect_uci(session,verified_web=verified_web); _gate(after)
    if before!=after or first!=read(): raise SafetyError('Этап 9R: результаты изменились во время проверки.')
    return first
