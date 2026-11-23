"""Stage 9J: read-only probe for a SEPARATELY mounted /rom SquashFS tree.

This is not a mechanism for looking behind a live bind mount. In some MiWiFi
builds /rom is not available. Even fully matching hashes do NOT establish that
the stock tree is the current hidden underlay, so cleanup remains prohibited.
No file contents, paths, mounts, device IDs, credentials or configs are exported.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .router_xmir_signature import inspect_signature, SignatureReport

PROTOCOL='XMIR_STOCK_VIEW_9J'
MAX_REPLY=800
# Exactly two public LuCI templates, pinned from user's 1.0.64 firmware image.
PINNED=(
    ('sysinfo', '/rom/usr/lib/lua/luci/view/web/inc/sysinfo.htm', 10280,
     'f3753920f7366c04f8ff1daf2c64d1b4b7e26330087714728bf3f351ca673722'),
    ('header', '/rom/usr/lib/lua/luci/view/web/inc/header.htm', 22657,
     'a8fd7440107a4685b3da4ce678dee6bebe9b5dd0b9d409ca1a286349a30b5c89'),
)
FILE_STATES=frozenset(('skipped','absent','link','other','unreadable','oversize',
                       'unstable','match','mismatch'))
MARKER_STATES=frozenset(('skipped','absent','link','file','other'))
ROM_STATES=frozenset(('absent','single','multiple'))
MATCH_STATES=frozenset(('yes','no','unknown'))


def build_command() -> str:
    """Fixed POSIX sh command, no user arguments, no writes, no mount operations."""
    cmd=[
        '[ -r /proc/self/mountinfo ] || exit 31',
        'command -v stat >/dev/null 2>&1 || exit 32',
        'command -v sha256sum >/dev/null 2>&1 || exit 33',
        "printf 'BEGIN|XMIR_STOCK_VIEW_9J\\n'",
        'cnt=0; fs=unknown; mode=unknown; sub=no; ro_link=no',
        "while IFS=' ' read -r id parent dev root dest opts rest; do",
        ' if [ "$dest" = /rom ]; then',
        '  cnt=$((cnt+1))',
        '  case " $rest " in *" - squashfs "*) fs=yes ;; *) fs=no ;; esac',
        '  case ",$opts," in *,ro,*) mode=yes ;; *) mode=no ;; esac',
        '  [ "$root" = / ] || mode=no',
        ' fi',
        ' case "$dest" in /rom/usr|/rom/usr/*) sub=yes ;; esac',
        'done < /proc/self/mountinfo',
        'if [ "$cnt" -eq 0 ]; then state=absent; fs=unknown; mode=unknown',
        'elif [ "$cnt" -eq 1 ]; then state=single',
        'else state=multiple; fs=unknown; mode=unknown; fi',
        # Do not follow symlinks in path prefixes leading into protected trees.
        'for p in /rom /rom/usr /rom/usr/lib /rom/usr/lib/lua /rom/usr/lib/lua/luci',
        'do [ -L "$p" ] && ro_link=yes; done',
        'for p in /rom/usr/lib/lua/luci/view /rom/usr/lib/lua/luci/view/web',
        'do [ -L "$p" ] && ro_link=yes; done',
        'for p in /rom/usr/lib/lua/luci/view/web/inc /rom/usr/lib/lua/luci/i18n',
        'do [ -L "$p" ] && ro_link=yes; done',
        'for p in /rom/usr/share /rom/usr/share/xiaoqiang',
        'do [ -L "$p" ] && ro_link=yes; done',
        'safe=no',
        'if [ "$state" = single ] && [ "$fs" = yes ] && [ "$mode" = yes ]',
        'then [ "$sub" = no ] && [ "$ro_link" = no ] && safe=yes; fi',
        'printf "ROM|%s|%s|%s|%s|%s\\n" "$state" "$fs" "$mode" "$sub" "$ro_link"',
        'probe() {',
        ' key=$1; path=$2; size=$3; want=$4',
        ' if [ "$safe" != yes ]; then val=skipped',
        ' elif [ -L "$path" ]; then val=link',
        ' elif [ ! -e "$path" ]; then val=absent',
        ' elif [ ! -f "$path" ]; then val=other',
        ' elif [ ! -r "$path" ]; then val=unreadable',
        ' else',
        '  a=$(stat -c %s "$path" 2>/dev/null) || exit 40',
        '  case "$a" in ""|*[!0-9]*) exit 41 ;; esac',
        '  if [ "$a" -gt 524288 ]; then val=oversize',
        '  else',
        '   h1=$(sha256sum "$path" 2>/dev/null) || exit 42',
        '   h2=$(sha256sum "$path" 2>/dev/null) || exit 43',
        '   b=$(stat -c %s "$path" 2>/dev/null) || exit 44',
        '   h1=${h1%% *}; h2=${h2%% *}',
        '   if [ "$h1" != "$h2" ] || [ "$a" != "$b" ]; then val=unstable',
        '   elif [ "$a" = "$size" ] && [ "$h1" = "$want" ]; then val=match',
        '   else val=mismatch; fi',
        '  fi',
        ' fi',
        ' printf "FILE|%s|%s\\n" "$key" "$val"',
        '}',
    ]
    for key,path,size,digest in PINNED:
        cmd.append(f"probe '{key}' '{path}' '{size}' '{digest}'")
    cmd.extend([
        'marker() {',
        ' key=$1; path=$2',
        ' if [ "$safe" != yes ]; then val=skipped',
        ' elif [ -L "$path" ]; then val=link',
        ' elif [ ! -e "$path" ]; then val=absent',
        ' elif [ -f "$path" ]; then val=file',
        ' else val=other; fi',
        ' printf "MARKER|%s|%s\\n" "$key" "$val"',
        '}',
        "marker 'xiaoqiang_version' '/rom/usr/share/xiaoqiang/xiaoqiang_version'",
        "marker 'factory_ru' '/rom/usr/lib/lua/luci/i18n/base.ru.lmo'",
        "marker 'factory_en' '/rom/usr/lib/lua/luci/i18n/base.en.lmo'",
        "printf 'END|XMIR_STOCK_VIEW_9J\\n'",
    ])
    script='\n'.join(cmd)
    if len(script.encode('ascii'))>=4096:
        raise RuntimeError('Stage 9J command exceeds SSH exec budget')
    return script


@dataclass(frozen=True)
class StockViewReport:
    signature: SignatureReport
    rom: tuple[str,str,str,str,str]
    files: tuple[tuple[str,str],...]
    markers: tuple[tuple[str,str],...]

    def text(self, lang='ru') -> str:
        ru=lang!='en'
        state,fs,mode,sub,link=self.rom
        lines=[
            ('BE6500 RN02 / MiWiFi 1.0.64 — заводской слой /rom (ТОЛЬКО ЧТЕНИЕ)' if ru
             else 'BE6500 RN02 / MiWiFi 1.0.64 — /rom stock view (READ ONLY)'),
            'protocol='+PROTOCOL,'router_write=NONE','router_delete=NONE',
            'router_unmount=NONE','router_reboot=NONE','file_contents_exported=NO',
            'device_ids_exported=NO','secrets_collected=NO','underlay_proven=NO',
            'cleanup_authorized=NO','rollback_ready=NO','',
            ('ПРОВЕРКА ДОСТУПНОСТИ /rom:' if ru else 'ROM VIEW AVAILABILITY:'),
            f'  mount={state}; squashfs={fs}; readonly={mode}; child_mount={sub}; symlink={link}',
            ('СОПОСТАВЛЕНИЕ С ЭТАЛОНОМ 1.0.64:' if ru else 'COMPARISON TO 1.0.64 IMAGE:'),
        ]
        for key,value in self.files:lines.append(f'  {key}: {value}')
        for key,value in self.markers:lines.append(f'  {key}: {value}')
        match=(state=='single' and fs=='yes' and mode=='yes' and sub=='no' and link=='no'
               and all(v=='match' for _,v in self.files) and
               dict(self.markers)=={'xiaoqiang_version':'file','factory_ru':'absent','factory_en':'absent'})
        lines += ['', 'stock_reference_match='+('yes' if match else 'not_confirmed'),
                  ('Даже совпадение не раскрывает скрытый слой непосредственно под XMiR bind-mount.' if ru
                   else 'Matching /rom does not prove the hidden underlay below live XMiR bind mounts.'),
                  ('Сверка 9D выполнена до и после чтения; старую очистку не запускать.' if ru
                   else '9D checked before and after read; never run the old uninstaller.'),
                  ('Очистка, установка и откат ещё запрещены; роутер не изменён.' if ru
                   else 'Cleanup, install and rollback remain blocked; no router changes.')]
        return '\n'.join(lines)+'\n'


def parse_reply(raw: str, signature: SignatureReport) -> StockViewReport:
    if not isinstance(raw,str) or not isinstance(signature,SignatureReport) or len(raw)>MAX_REPLY or '\x00' in raw or '\ufffd' in raw:
        raise SafetyError('Этап 9J: некорректный ответ.')
    lines=raw.splitlines()
    if len(lines)!=8 or lines[0]!='BEGIN|'+PROTOCOL or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('Этап 9J: неполный ответ.')
    hdr=lines[1].split('|')
    if len(hdr)!=6 or hdr[0]!='ROM':raise SafetyError('Этап 9J: неизвестный тип mount.')
    state,fs,mode,sub,link=hdr[1:]
    if state not in ROM_STATES or fs not in MATCH_STATES or mode not in MATCH_STATES or sub not in ('yes','no') or link not in ('yes','no'):
        raise SafetyError('Этап 9J: неизвестная категория.')
    if (state!='single' and (fs!='unknown' or mode!='unknown')) or (state=='single' and (fs=='unknown' or mode=='unknown')):
        raise SafetyError('Этап 9J: противоречивые сведения о /rom.')
    files=[]
    for (key,*_),line in zip(PINNED,lines[2:4]):
        cols=line.split('|')
        if len(cols)!=3 or cols[:2]!=['FILE',key] or cols[2] not in FILE_STATES:raise SafetyError('Этап 9J: неизвестный файл.')
        files.append((key,cols[2]))
    markers=[]
    for key,line in zip(('xiaoqiang_version','factory_ru','factory_en'),lines[4:7]):
        cols=line.split('|')
        if len(cols)!=3 or cols[:2]!=['MARKER',key] or cols[2] not in MARKER_STATES:raise SafetyError('Этап 9J: неизвестный маркер.')
        markers.append((key,cols[2]))
    ready=(state=='single' and fs=='yes' and mode=='yes' and sub=='no' and link=='no')
    if not ready and any(v!='skipped' for _,v in files+markers):
        raise SafetyError('Этап 9J: проверка файлов при неподтверждённой /rom.')
    return StockViewReport(signature,(state,fs,mode,sub,link),tuple(files),tuple(markers))


def inspect_stock_view(session,verified_web=None) -> StockViewReport:
    before=inspect_signature(session,verified_web=verified_web)
    try:
        rc,out,err=session.run(build_command(),timeout=40,limit=MAX_REPLY)
    except Exception:
        raise SafetyError('Этап 9J: SSH не выполнил чтение; состояние роутера не менялось.') from None
    if rc!=0 or err.strip():raise SafetyError('Этап 9J: команда чтения отклонена или прервана.')
    result=parse_reply(out,before)
    after=inspect_signature(session,verified_web=verified_web)
    if before!=after:raise SafetyError('Этап 9J: состояние XMiR изменилось во время чтения.')
    return result
