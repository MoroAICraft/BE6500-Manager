"""Stage 8: bounded, non-recursive inventory of public LuCI web templates.

ONLY three fixed firmware web view directories, direct .htm children. This
supersedes *guessing* names of missing templates. Root SSH identity is checked
with the same guard as stages 4-6. Router writes, configuration reads, recursive
traversal and language installation are not part of this module.

8A prints filename, size and digest only. 8B exports verified PUBLIC SOURCE
TEMPLATES into a local ZIP with explicit confirmation in the GUI. Templates
can contain firmware implementation details: review ZIP before sharing.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import zipfile

from .core import SafetyError
from .router_language_trace import inspect_language_trace

PROTOCOL = 'LANG_WEB_CATALOG_8'
BASE = '/usr/lib/lua/luci/view/web'
# Based on already exported stage-4 template paths, not arbitrary filesystem paths.
DIRECTORIES = (('root', BASE), ('setting', BASE + '/setting'), ('inc', BASE + '/inc'))
DIR_MAP = dict(DIRECTORIES)
MAX_FILES = 100
MAX_FILE = 256 * 1024
MAX_TOTAL = 5 * 1024 * 1024
MAX_SCAN_CHARS = 16000
VALID_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}\.htm\Z')
VALID_HASH = re.compile(r'[0-9a-f]{64}\Z')
VALID_SIZE = re.compile(r'[1-9][0-9]{0,6}\Z')
VALID_BASE64 = re.compile(r'[A-Za-z0-9+/=\r\n]*\Z')


def build_inventory_command() -> str:
    """Only shell globs over three direct public view folders, never recursive."""
    lines = [
        'command -v stat >/dev/null 2>&1 || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        "count=0",
        f"printf 'BEGIN|{PROTOCOL}|SCAN\\n'",
    ]
    for folder, directory in DIRECTORIES:
        q = "'" + directory + "'"
        # Individual fixed literal directory; globs only on its direct children.
        lines += [
            f'if [ -d {q} ] && [ ! -L {q} ]; then',
            f'  for f in {q}/*.htm; do',
            '    [ -e "$f" ] || continue',
            '    [ ! -L "$f" ] && [ -f "$f" ] && [ -r "$f" ] || continue',
            '    name=${f##*/}',
            '    case "$name" in *[!A-Za-z0-9_.-]*|.*|*..*|"") continue ;; esac',
            '    count=$((count+1))',
            f'    [ "$count" -le {MAX_FILES} ] || exit 25',
            '    bytes=$(stat -c %s "$f" 2>/dev/null) || exit 26',
            '    case "$bytes" in ""|*[!0-9]*) exit 27 ;; esac',
            f'    if [ "$bytes" -eq 0 ] || [ "$bytes" -gt {MAX_FILE} ]; then',
            f'      printf \'ITEM|{folder}|%s|oversize\\n\' "$name"',
            '    else',
            '      digest=$(sha256sum "$f" 2>/dev/null) || exit 28',
            '      set -- $digest',
            f'      printf \'ITEM|{folder}|%s|ok|%s|%s\\n\' "$name" "$bytes" "$1"',
            '    fi',
            '  done',
            'fi',
        ]
    lines.append(f"printf 'END|{PROTOCOL}|SCAN\\n'")
    return '\n'.join(lines)


@dataclass(frozen=True)
class PublicTemplate:
    folder: str
    name: str
    state: str
    size: int = 0
    sha256: str = ''

    def relpath(self) -> str:
        return self.name if self.folder == 'root' else self.folder + '/' + self.name


@dataclass(frozen=True)
class PublicCatalog:
    entries: tuple[PublicTemplate, ...]

    def text(self, lang='ru'):
        ru = lang != 'en'
        lines = [
            ('BE6500 RN02 / MiWiFi 1.0.64 — каталог шаблонов (ТОЛЬКО ЧТЕНИЕ)' if ru
             else 'BE6500 RN02 / MiWiFi 1.0.64 — web template catalog (READ-ONLY)'),
            f'protocol={PROTOCOL}', 'router_write=NONE', 'configuration_read=NONE',
            'source=three fixed public LuCI view directories, direct .htm files only',
            'contents_read=HASH_ONLY', 'files_exported=NO',
            f'files_found={len(self.entries)}', '',
        ]
        for e in self.entries:
            if e.state == 'ok':
                lines.append(f'{e.relpath()}: {e.size} bytes, SHA256={e.sha256}')
            else:
                lines.append(f'{e.relpath()}: {e.state}')
        lines.extend(['',
            ('Если файлов нет — это ещё не ошибка. Подкаталоги не обходились. '
             'Для последующего ZIP используется отдельное явное подтверждение.' if ru else
             'Missing entries do not imply a firmware error. No recursive traversal. '
             'Source ZIP export requires separate consent.'),
            ('ZIP с исходниками необходимо просмотреть перед передачей другим лицам.' if ru else
             'Review source ZIP before sharing with anyone else.'),
        ])
        return '\n'.join(lines) + '\n'


def _check_entry(e: PublicTemplate):
    if (not isinstance(e, PublicTemplate) or e.folder not in DIR_MAP or
        not VALID_NAME.fullmatch(e.name) or '..' in e.name or
        (e.state not in ('ok', 'oversize'))):
        raise SafetyError('Недопустимый шаблон или имя.')
    if e.state == 'ok':
        if not 1 <= e.size <= MAX_FILE or not VALID_HASH.fullmatch(e.sha256):
            raise SafetyError('Недопустимые метаданные шаблона.')
    elif e.size != 0 or e.sha256:
        raise SafetyError('Недопустимое состояние большого файла.')


def parse_inventory(raw: str) -> PublicCatalog:
    if not isinstance(raw, str) or len(raw) > MAX_SCAN_CHARS or '\x00' in raw or '\ufffd' in raw:
        raise SafetyError('Недопустимый ответ каталога.')
    lines = raw.splitlines()
    if (not 2 <= len(lines) <= MAX_FILES+2 or
        lines[0] != f'BEGIN|{PROTOCOL}|SCAN' or
        lines[-1] != f'END|{PROTOCOL}|SCAN'):
        raise SafetyError('Неполный ответ инвентаризации шаблонов.')
    seen, entries = set(), []
    for line in lines[1:-1]:
        p = line.split('|')
        if len(p) == 4 and p[0] == 'ITEM' and p[3] == 'oversize':
            e = PublicTemplate(p[1],p[2],'oversize')
        elif len(p) == 6 and p[0] == 'ITEM' and p[3] == 'ok' and VALID_SIZE.fullmatch(p[4]):
            e = PublicTemplate(p[1],p[2],'ok',int(p[4]),p[5])
        else:
            raise SafetyError('Неверный формат строки каталога.')
        _check_entry(e)
        if (e.folder,e.name) in seen:
            raise SafetyError('Повторяющийся исходный шаблон.')
        seen.add((e.folder,e.name)); entries.append(e)
    # Deterministic comparison regardless of filesystem enumeration order.
    return PublicCatalog(tuple(sorted(entries,key=lambda e:(e.folder,e.name))))


def inspect_public_catalog(session, verified_web=None) -> PublicCatalog:
    inspect_language_trace(session, verified_web=verified_web)
    rc, output, error = session.run(build_inventory_command(),timeout=45,limit=MAX_SCAN_CHARS)
    if rc != 0 or error.strip():
        raise SafetyError('Не удалось безопасно перечислить веб-шаблоны.')
    return parse_inventory(output)


def _file_path(e: PublicTemplate) -> str:
    _check_entry(e)
    return DIR_MAP[e.folder] + '/' + e.name


def build_export_command(e: PublicTemplate) -> str:
    if e.state != 'ok':
        raise SafetyError('Нельзя копировать слишком большой шаблон.')
    # Paths are constructed from a literal fixed directory + strict filename regex.
    p = "'" + _file_path(e) + "'"
    d = "'" + DIR_MAP[e.folder] + "'"
    return '\n'.join([
        'command -v stat >/dev/null 2>&1 || exit 11',
        'command -v sha256sum >/dev/null 2>&1 || exit 12',
        'command -v base64 >/dev/null 2>&1 || exit 13',
        f'[ -d {d} ] && [ ! -L {d} ] || exit 21',
        f'[ ! -L {p} ] && [ -f {p} ] && [ -r {p} ] || exit 14',
        f'[ "$(stat -c %s {p} 2>/dev/null)" = "{e.size}" ] || exit 15',
        f'digest=$(sha256sum {p} 2>/dev/null) || exit 16',
        f'set -- $digest; [ "$1" = "{e.sha256}" ] || exit 17',
        f"printf 'BEGIN|{PROTOCOL}|DATA|{e.folder}|{e.name}|{e.size}|{e.sha256}\\n'",
        f'base64 {p} || exit 18',
        f'digest=$(sha256sum {p} 2>/dev/null) || exit 19',
        f'set -- $digest; [ "$1" = "{e.sha256}" ] || exit 20',
        f"printf '\\nEND|{PROTOCOL}|DATA|{e.folder}|{e.name}\\n'",
    ])


def parse_template(e: PublicTemplate, raw: str) -> bytes:
    if e.state != 'ok':
        raise SafetyError('Запрошен неизвестный шаблон.')
    _check_entry(e)
    head=f'BEGIN|{PROTOCOL}|DATA|{e.folder}|{e.name}|{e.size}|{e.sha256}\n'
    tail=f'\nEND|{PROTOCOL}|DATA|{e.folder}|{e.name}\n'
    cap=((e.size+2)//3)*4 + e.size//30 + 2048
    if (not isinstance(raw,str) or len(raw)>cap or '\x00' in raw or '\ufffd' in raw or
        not raw.startswith(head) or not raw.endswith(tail)):
        raise SafetyError('Передача исходного шаблона не завершена.')
    payload=raw[len(head):-len(tail)]
    if not VALID_BASE64.fullmatch(payload):
        raise SafetyError('Недопустимые данные шаблона.')
    try:
        contents=base64.b64decode(payload.replace('\r','').replace('\n',''),validate=True)
    except (binascii.Error, ValueError):
        raise SafetyError('Повреждённая кодировка шаблона.') from None
    if len(contents)!=e.size or hashlib.sha256(contents).hexdigest()!=e.sha256:
        raise SafetyError('Размер или контрольная сумма не совпадает.')
    return contents


@dataclass(frozen=True)
class PublicCatalogBundle:
    inventory: PublicCatalog
    files: tuple[tuple[str, bytes], ...]


def collect_public_catalog(session, verified_web=None) -> PublicCatalogBundle:
    before=inspect_public_catalog(session,verified_web=verified_web)
    available=[e for e in before.entries if e.state=='ok']
    if not available or len(available)>MAX_FILES or sum(e.size for e in available)>MAX_TOTAL:
        raise SafetyError('Слишком большой объём шаблонов; экспорт заблокирован.')
    files=[]
    for e in available:
        limit=((e.size+2)//3)*4 + e.size//30 + 2048
        rc,out,err=session.run(build_export_command(e),timeout=50,limit=limit)
        if rc!=0 or err.strip():
            raise SafetyError('Экспорт шаблона прерван; неполный ZIP не будет создан.')
        files.append((e.relpath(),parse_template(e,out)))
    after=inspect_public_catalog(session,verified_web=verified_web)
    if before!=after:
        raise SafetyError('Файлы изменились между проверками; экспорт отменён.')
    return PublicCatalogBundle(before,tuple(files))


def save_public_catalog(bundle: PublicCatalogBundle, filename: str|Path) -> Path:
    if not isinstance(bundle,PublicCatalogBundle):
        raise SafetyError('Неверный тип набора шаблонов.')
    dst=Path(filename)
    if dst.suffix.lower()!='.zip' or not dst.parent.is_dir():
        raise SafetyError('Укажите ZIP в существующей папке ПК.')
    entries={e.relpath():e for e in bundle.inventory.entries if e.state=='ok'}
    if (not entries or len(entries)!=len(bundle.files) or
        len(set(key for key,_ in bundle.files))!=len(entries)):
        raise SafetyError('Неполный или дублированный комплект.')
    total=0
    for path,contents in bundle.files:
        if path not in entries or not isinstance(contents,bytes):
            raise SafetyError('Неизвестный ресурс ZIP.')
        e=entries[path]
        if len(contents)!=e.size or hashlib.sha256(contents).hexdigest()!=e.sha256:
            raise SafetyError('Ошибка контрольной суммы перед сохранением.')
        total+=len(contents)
    if total>MAX_TOTAL:
        raise SafetyError('Превышен общий объём ZIP.')
    manifest={
        'protocol':PROTOCOL,'target':'BE6500 RN02 / MiWiFi 1.0.64',
        'router_write':'NONE','source':'Three fixed public LuCI web view folders',
        'files':{key:{'size':e.size,'sha256':e.sha256} for key,e in sorted(entries.items())},
        'skipped':{e.relpath():e.state for e in bundle.inventory.entries if e.state!='ok'},
        'review_warning':'Router source templates may contain firmware implementation details. Review before sharing.',
    }
    fd,temp=tempfile.mkstemp(prefix='.be6500-stage8-',suffix='.tmp',dir=dst.parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(temp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for path,data in bundle.files:
                z.writestr('templates/'+path,data)
            z.writestr('manifest.json',json.dumps(manifest,ensure_ascii=False,indent=2)+'\n')
            z.writestr('README_RU.txt',
                'Этап 8Б. Только шаблоны из трёх публичных каталогов LuCI (без обхода подкаталогов).\n'
                'Исходники могут содержать техническую информацию прошивки.\n'
                'ПЕРЕД ОТПРАВКОЙ проверьте содержимое архива, особенно встроенные данные и скрипты.\n'
                'На роутере ничего не записывалось. Языки, SSH/root, firewall и настройки не изменялись.\n')
        with zipfile.ZipFile(temp) as z:
            if z.testzip() is not None:
                raise SafetyError('ZIP не прошёл проверку целостности.')
        os.replace(temp,dst)
    finally:
        try: os.unlink(temp)
        except FileNotFoundError: pass
    return dst
