"""Stage 9D: fixed-path, read-only check of the published XMiR mirror layout.

The upstream xmir-patcher data/lang_patch.sh names two /tmp mirror trees and
bind-mounts them onto Xiaomi and LuCI trees. A structural match is NOT proof
of ownership and NEVER grants permission to unmount, delete, or install.

Only allowlisted categorical fields are exported; never export full mountinfo,
mount source paths, source device IDs, file contents, or SSH credentials.
"""
from __future__ import annotations
from dataclasses import dataclass

from .core import SafetyError
from .router_xmir_audit import inspect_xmir_preflight, XmirPreflight, MOUNTS

PROTOCOL = 'XMIR_SIGNATURE_9D'
MAX_REPLY = 900
EXPECTED = (
    ('luci_mount', '/usr/lib/lua/luci', '/_usr_lib_lua_luci',
     '/tmp/_usr_lib_lua_luci', '/tmp/_usr_lib_lua_luci/i18n.lua'),
    ('xiaoqiang_mount', '/usr/share/xiaoqiang', '/_usr_share_xiaoqiang',
     '/tmp/_usr_share_xiaoqiang', '/tmp/_usr_share_xiaoqiang/xiaoqiang_version'),
)
STATES = frozenset(('absent', 'single', 'multiple'))
MATCHES = frozenset(('yes','no','unknown'))
ENTRY = frozenset(('absent','directory','file','link','other'))


def build_command() -> str:
    """Short POSIX /bin/sh. No file content, writes, mount commands or arbitrary input."""
    parts = [
        '[ -r /proc/self/mountinfo ] || exit 31',
        "printf 'BEGIN|XMIR_SIGNATURE_9D\\n'",
        'scan() {',
        ' k=$1; t=$2; want=$3; mirror=$4; marker=$5',
        ' nt=0; nd=0; tp=; got=; mt=unknown; fstype=other',
        " while IFS=' ' read -r id parent dev root dest opts tail; do",
        '  if [ "$dest" = /tmp ]; then nt=$((nt+1)); tp=$dev; fi',
        '  if [ "$dest" = "$t" ]; then',
        '   nd=$((nd+1)); got=$dev',
        '   if [ "$root" = "$want" ]; then mt=yes; else mt=no; fi',
        '   case " $tail " in *" - tmpfs "*) fstype=tmpfs ;; *) fstype=other ;; esac',
        '  fi',
        ' done < /proc/self/mountinfo',
        ' if [ "$nd" -eq 0 ]; then state=absent; mt=unknown; same=unknown',
        ' elif [ "$nd" -ne 1 ]; then state=multiple; mt=unknown; same=unknown',
        ' else',
        '  state=single; same=unknown',
        '  if [ "$nt" -eq 1 ]; then',
        '   if [ "$got" = "$tp" ]; then same=yes; else same=no; fi',
        '  fi',
        ' fi',
        ' if [ -L "$mirror" ]; then mstate=link',
        ' elif [ -d "$mirror" ]; then mstate=directory',
        ' elif [ -e "$mirror" ]; then mstate=other',
        ' else mstate=absent; fi',
        ' if [ -L "$marker" ]; then pstate=link',
        ' elif [ -f "$marker" ]; then pstate=file',
        ' elif [ -e "$marker" ]; then pstate=other',
        ' else pstate=absent; fi',
        ' printf "MOUNT|%s|%s|%s|%s|%s|%s|%s\\n" "$k" "$state" "$mt" "$fstype" "$same" "$mstate" "$pstate"',
        '}',
    ]
    for key, target, root, mirror, marker in EXPECTED:
        for path in (target, root, mirror, marker):
            if not path.startswith('/') or not all(c.isalnum() or c in '/_.-' for c in path):
                raise RuntimeError('Unsafe compiled-in XMiR path')
        parts.append(f"scan '{key}' '{target}' '{root}' '{mirror}' '{marker}'")
    parts.append("printf 'END|XMIR_SIGNATURE_9D\\n'")
    result = '\n'.join(parts)
    if len(result.encode('ascii')) > 4096:
        raise RuntimeError('Stage 9D SSH command exceeds safe size budget')
    return result


@dataclass(frozen=True)
class SignatureReport:
    preflight: XmirPreflight
    matches: tuple[tuple[str,str,str,str,str,str,str], ...]

    def text(self, lang: str = 'ru') -> str:
        ru = lang != 'en'
        lines = [
            ('BE6500 RN02 / MiWiFi 1.0.64 — проверка схемы XMiR (ТОЛЬКО ЧТЕНИЕ)' if ru
             else 'BE6500 RN02 / MiWiFi 1.0.64 — XMiR mirror signature (READ ONLY)'),
            'protocol='+PROTOCOL, 'router_write=NONE', 'router_delete=NONE',
            'router_unmount=NONE', 'scripts_executed=NO', 'file_contents_exported=NO',
            'mount_source_paths_exported=NO', 'device_ids_exported=NO',
            'secrets_collected=NO', 'bind_origin_proven=NO',
            'cleanup_authorized=NO', 'rollback_ready=NO', '',
            ('СООТВЕТСТВИЕ ОПУБЛИКОВАННОЙ СХЕМЕ XMiR:' if ru
             else 'STRUCTURAL MATCH TO PUBLISHED XMiR MIRROR SCHEME:'),
        ]
        for k,state,root,fs,same,mstate,pstate in self.matches:
            lines.append(f'  {k}: mount={state}; root_expected={root}; '
                         f'filesystem={fs}; device_matches_tmp={same}; '
                         f'mirror_dir={mstate}; marker={pstate}')
        ready = all(state=='single' and root=='yes' and fs=='tmpfs' and same=='yes'
                    and mstate=='directory' and pstate=='file'
                    for _,state,root,fs,same,mstate,pstate in self.matches)
        lines.extend(['', 'structural_signature='+('consistent' if ready else 'incomplete'),
                      ('Это структурное совпадение, НЕ доказательство владельца монтирования.' if ru
                       else 'This is a structural match, NOT proof of mount ownership.'),
                      ('9А подтверждён до и после чтения. Старый деинсталлятор НЕ запускать.' if ru
                       else '9A confirmed before and after read. DO NOT run old uninstaller.'),
                      ('Очистка и откат запрещены до проверенного бэкапа и аварийного восстановления.' if ru
                       else 'Cleanup and rollback blocked pending tested backup and recovery.'),
                      ('На роутере ничего не изменено.' if ru else 'No changes made to router.')])
        return '\n'.join(lines)+'\n'


def parse_reply(raw: str, preflight: XmirPreflight) -> SignatureReport:
    if not isinstance(raw,str) or not isinstance(preflight,XmirPreflight) or len(raw)>MAX_REPLY or '\ufffd' in raw or '\x00' in raw:
        raise SafetyError('Этап 9D: некорректный ответ диагностики.')
    lines=raw.splitlines()
    if (len(lines)!=len(EXPECTED)+2 or lines[0]!='BEGIN|'+PROTOCOL
            or lines[-1]!='END|'+PROTOCOL):
        raise SafetyError('Этап 9D: неполный или неожиданный ответ.')
    mounts=dict(preflight.mounts)
    matches=[]
    for (key,*_), line in zip(EXPECTED,lines[1:-1]):
        fields=line.split('|')
        if len(fields)!=8 or fields[:2]!=['MOUNT',key]:
            raise SafetyError('Этап 9D: неизвестное поле.')
        state,root,fs,same,mstate,pstate=fields[2:]
        if (state not in STATES or root not in MATCHES or fs not in ('tmpfs','other')
                or same not in MATCHES or mstate not in ENTRY or pstate not in ENTRY):
            raise SafetyError('Этап 9D: неизвестная категория.')
        if state!='single' and (root!='unknown' or same!='unknown'):
            raise SafetyError('Этап 9D: противоречивые метаданные.')
        if state=='single' and root=='unknown':
            raise SafetyError('Этап 9D: нет данных для установленного mount.')
        if mounts[key]!=state:
            raise SafetyError('Этап 9D: число mount отличается от диагностики 9А.')
        matches.append((key,state,root,fs,same,mstate,pstate))
    return SignatureReport(preflight,tuple(matches))


def inspect_signature(session, verified_web=None) -> SignatureReport:
    before=inspect_xmir_preflight(session,verified_web=verified_web)
    try:
        rc,out,err=session.run(build_command(),timeout=40,limit=MAX_REPLY)
    except Exception as exc:
        # Never pass remote exception details (paths/credentials) to UI.
        raise SafetyError('Этап 9D: SSH не выполнил проверку; роутер не изменён.') from None
    if rc!=0 or err.strip():
        raise SafetyError('Этап 9D: команда завершилась ошибкой; роутер не изменён.')
    result=parse_reply(out,before)
    after=inspect_xmir_preflight(session,verified_web=verified_web)
    if before!=after:
        raise SafetyError('Этап 9D: состояние XMiR/SSH изменилось во время проверки.')
    return result
