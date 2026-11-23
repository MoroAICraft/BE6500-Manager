"""Stage 9B — read-only mountinfo classification for two XMiR mount points.

Neither classification nor mount count is proof that XMiR owns a mount.
No path, device name, mount option, token or secret is returned from router.
Clean/install/unmount operations are intentionally absent.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .router_xmir_audit import inspect_xmir_preflight, MOUNTS, XmirPreflight

PROTOCOL = 'XMIR_MOUNTINFO_9B'
MAX_REPLY = 768
MOUNT_STATES = frozenset(('absent', 'single', 'multiple'))
ROOT_CLASSES = frozenset(('none', 'patches_tree', 'data_tree', 'system_tree',
                          'filesystem_root', 'other', 'unknown'))
FS_CLASSES = frozenset(('none','ubifs','overlay','squashfs','tmpfs','ext4','other','unknown'))


def build_command() -> str:
    """Fixed, short POSIX-sh command. Read /proc/self/mountinfo ONLY."""
    lines = [
        '[ -r /proc/self/mountinfo ] || exit 31',
        "printf 'BEGIN|XMIR_MOUNTINFO_9B\\n'",
    ]
    for key, target in MOUNTS:
        assert target.startswith('/') and "'" not in target
        lines.extend([
            'n=0; src=none; fs=none',
            "while IFS=' ' read -r mid parent dev root dest options tail; do",
            f'  if [ "$dest" = "{target}" ]; then',
            '    n=$((n+1))',
            '    case "$root" in',
            '      /etc/crontabs/patches|/etc/crontabs/patches/*) src=patches_tree ;;',
            '      /data/*) src=data_tree ;;',
            '      /usr/*|/www/*|/etc/*) src=system_tree ;;',
            '      /) src=filesystem_root ;;',
            '      *) src=other ;;',
            '    esac',
            '    case " $tail " in',
            '      *" - ubifs "*) fs=ubifs ;;',
            '      *" - overlay "*) fs=overlay ;;',
            '      *" - squashfs "*) fs=squashfs ;;',
            '      *" - tmpfs "*) fs=tmpfs ;;',
            '      *" - ext4 "*) fs=ext4 ;;',
            '      *) fs=other ;;',
            '    esac',
            '  fi',
            'done < /proc/self/mountinfo',
            'if [ "$n" -eq 0 ]; then state=absent; src=none; fs=none;',
            'elif [ "$n" -eq 1 ]; then state=single;',
            'else state=multiple; src=unknown; fs=unknown; fi',
            f'printf "MOUNT|{key}|%s|%s|%s\\n" "$state" "$src" "$fs"',
        ])
    lines.append("printf 'END|XMIR_MOUNTINFO_9B\\n'")
    return '\n'.join(lines)


@dataclass(frozen=True)
class MountInfoReport:
    preflight: XmirPreflight
    classified: tuple[tuple[str,str,str,str], ...]

    def text(self, lang: str='ru') -> str:
        ru = lang != 'en'
        lines = [
            ('BE6500 RN02 / MiWiFi 1.0.64 — происхождение монтирований XMiR'
             if ru else 'BE6500 RN02 / MiWiFi 1.0.64 — XMiR mount origin inspection'),
            'protocol='+PROTOCOL,
            'router_write=NONE', 'router_delete=NONE', 'router_unmount=NONE',
            'scripts_executed=NO', 'secrets_collected=NO',
            'mount_source_paths_exported=NO', 'file_contents_exported=NO',
            'bind_origin_proven=NO', 'cleanup_authorized=NO', 'rollback_ready=NO', '',
            ('ТОЛЬКО КЛАССЫ ИСТОЧНИКОВ И ТИПЫ ФАЙЛОВЫХ СИСТЕМ:' if ru
             else 'ONLY SOURCE PATH CLASSES AND FILESYSTEM TYPES:'),
        ]
        for k,state,source,fs in self.classified:
            lines.append(f'  {k}: {state}; root_class={source}; filesystem={fs}')
        lines += ['', ('СОГЛАСОВАННОСТЬ С ПРОВЕРКОЙ 9А: подтверждена.' if ru
                       else 'CONSISTENCY WITH 9A: confirmed.'),
                  ('Категория patches_tree означает только нахождение root в указанном дереве;'
                   ' не доказывает авторство скрипта, файлов, bind-mount или исходной прошивки.' if ru
                   else 'patches_tree only describes the reported root prefix; it does not'
                   ' prove script, file, bind-mount or factory ownership.'),
                  ('Откат и очистка всё ещё ЗАПРЕЩЕНЫ. Старый lang_uninstall.sh не запускать.' if ru
                   else 'Rollback and cleanup are still BLOCKED. Do not run old lang_uninstall.sh.'),
                  ('Информация о файлах и хуках остаётся в отчёте 9А; менять их не требуется.' if ru
                   else 'Existing file and hook evidence remains in the 9A report; no changes needed.'),
                  ('На роутере ничего не изменено.' if ru else 'No router changes were made.')]
        return '\n'.join(lines)+'\n'


def parse_reply(raw: str, preflight: XmirPreflight) -> MountInfoReport:
    if not isinstance(raw,str) or not isinstance(preflight,XmirPreflight) or len(raw)>MAX_REPLY or '\x00' in raw or '\ufffd' in raw:
        raise SafetyError('Этап 9Б: некорректные параметры.')
    lines=raw.splitlines()
    if len(lines)!=len(MOUNTS)+2 or lines[0]!='BEGIN|'+PROTOCOL or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('Этап 9Б: ответ неполный или изменён.')
    result=[]
    old=dict(preflight.mounts)
    for (key,_), line in zip(MOUNTS,lines[1:-1]):
        bits=line.split('|')
        if len(bits)!=5 or bits[:2]!=['MOUNT',key]:
            raise SafetyError('Этап 9Б: неожиданные поля монтирования.')
        state,source,fs=bits[2:]
        if state not in MOUNT_STATES or source not in ROOT_CLASSES or fs not in FS_CLASSES:
            raise SafetyError('Этап 9Б: неизвестное состояние монтирования.')
        if (state=='absent' and (source!='none' or fs!='none')) or (state=='multiple' and (source!='unknown' or fs!='unknown')) or (state=='single' and (source in ('none','unknown') or fs in ('none','unknown'))):
            raise SafetyError('Этап 9Б: противоречивые метаданные.')
        if old[key]!=state:
            raise SafetyError('Этап 9Б: /proc/mounts и mountinfo не совпадают.')
        result.append((key,state,source,fs))
    return MountInfoReport(preflight, tuple(result))


def inspect_mount_origin(session, verified_web=None) -> MountInfoReport:
    before=inspect_xmir_preflight(session,verified_web=verified_web)
    rc,out,err=session.run(build_command(),timeout=40,limit=MAX_REPLY)
    if rc!=0 or err.strip():
        raise SafetyError('Этап 9Б: не удалось прочитать mountinfo, ничего не изменено.')
    report=parse_reply(out,before)
    after=inspect_xmir_preflight(session,verified_web=verified_web)
    if after!=before:
        raise SafetyError('Этап 9Б: состояние XMiR/SSH изменилось во время проверки.')
    return report
