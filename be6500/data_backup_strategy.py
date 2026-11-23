"""Only metadata for planning exclusion-aware live /data archive.

No file listing, no reads of /data entries or device bytes. Only fixed tar --help,
command discovery, and /proc/mounts. This is NOT permission to archive.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .topology import Topology
from .data_backup_preflight import inspect_data_backup_preflight

# Never relay raw tar --help or mountpoint names. Printed fields have tiny enums.
DATA_STRATEGY_COMMAND = r'''printf 'START|1\n'
if command -v tar >/dev/null 2>&1; then
 help=$(tar --help 2>&1)
 if [ -n "$help" ]; then
  printf 'TAR|present\n'
  exclude=no; exclude_from=no; onefs=no; xattrs=no; acls=no; numeric=no
  case "$help" in *--exclude[=[:space:]]*) exclude=yes;; esac
  case "$help" in *--exclude-from*) exclude_from=yes;; esac
  case "$help" in *--one-file-system*) onefs=yes;; esac
  case "$help" in *--xattrs*) xattrs=yes;; esac
  case "$help" in *--acls*) acls=yes;; esac
  case "$help" in *--numeric-owner*) numeric=yes;; esac
  printf 'FLAGS|%s|%s|%s|%s|%s|%s\n' "$exclude" "$exclude_from" "$onefs" "$xattrs" "$acls" "$numeric"
 else
  printf 'TAR|empty\n'
  printf 'FLAGS|no|no|no|no|no|no\n'
 fi
else
 printf 'TAR|absent\n'
 printf 'FLAGS|no|no|no|no|no|no\n'
fi
if command -v bsdtar >/dev/null 2>&1; then bsdtar_status=yes; else bsdtar_status=no; fi
if command -v getfattr >/dev/null 2>&1; then getfattr_status=yes; else getfattr_status=no; fi
if command -v getfacl >/dev/null 2>&1; then getfacl_status=yes; else getfacl_status=no; fi
if command -v rsync >/dev/null 2>&1; then rsync_status=yes; else rsync_status=no; fi
printf 'TOOLS|%s|%s|%s|%s\n' "$bsdtar_status" "$getfattr_status" "$getfacl_status" "$rsync_status"
count=0; safe=0; kind=none
while read -r src dst fs opts extra; do
 case "$dst" in
 /data/*)
  if [ "$count" -lt 100 ]; then count=$((count+1)); fi
  case "$dst" in
   *[!A-Za-z0-9_./-]*|*/../*|*/..|*/./*|*/.) : ;;
   *) if [ "$safe" -lt 100 ]; then safe=$((safe+1)); fi;;
  esac
  case "$fs" in
   tmpfs) this=tmpfs;;
   proc|procfs) this=proc;;
   overlay) this=overlay;;
   *) this=other;;
  esac
  if [ "$kind" = none ]; then kind=$this
  elif [ "$kind" != "$this" ]; then kind=mixed
  fi;;
 esac
done < /proc/mounts
if [ "$count" -eq 100 ]; then count=many; safe=many; kind=mixed; fi
printf 'SUB|%s|%s|%s\n' "$count" "$safe" "$kind"
printf 'END|1\n' '''

FEATURES = ('exclude', 'exclude_from', 'one_file_system', 'xattrs', 'acls', 'numeric_owner')
TOOLS = ('bsdtar', 'getfattr', 'getfacl', 'rsync')

@dataclass(frozen=True)
class DataStrategy:
    tar_help: str
    features: tuple[tuple[str, str], ...]
    tools: tuple[tuple[str, str], ...]
    submount_count: str
    simple_mount_count: str
    nested_type: str

    def lines(self) -> list[str]:
        fs = dict(self.features)
        ts = dict(self.tools)
        flag = lambda key: 'упомянут' if fs[key]=='yes' else 'не обнаружен в справке'
        count = '100 или более' if self.submount_count == 'many' else self.submount_count
        safe = 'не определено (слишком много)' if self.simple_mount_count=='many' else self.simple_mount_count
        kinds = {'none':'нет', 'tmpfs':'tmpfs', 'proc':'proc', 'overlay':'overlay',
                 'other':'другой тип', 'mixed':'разные типы / слишком много'}
        result = [
            'Xiaomi BE6500 RN02 / 1.0.64 — уточнение стратегии файловой копии /data',
            'ТОЛЬКО ДИАГНОСТИКА: /proc/mounts, наличие команд и tar --help.',
            'Имена вложенных монтирований и файлов, сырой вывод tar не передаются.',
            'Каталог /data не перечисляется и не читается; архивирование не запускается.',
            '',
            'Подтверждённый контекст: /data = UBIFS, ubi1_1, rw; ubi1 → mtd23.',
            'tar --help: ' + {'present':'ответ получен', 'empty':'пустой ответ',
                              'absent':'tar не обнаружен'}[self.tar_help],
            'Параметры, только УПОМЯНУТЫЕ в справке (не испытаны):',
            ' --exclude: ' + flag('exclude'),
            ' --exclude-from: ' + flag('exclude_from'),
            ' --one-file-system: ' + flag('one_file_system'),
            ' --xattrs: ' + flag('xattrs'),
            ' --acls: ' + flag('acls'),
            ' --numeric-owner: ' + flag('numeric_owner'),
            '',
            'Другие средства (проверено только наличие в PATH):',
        ]
        result += [' '+tool+': '+('есть' if ts[tool]=='yes' else 'не обнаружен') for tool in TOOLS]
        result += [
            '',
            'Вложенные монтирования в /data (только метаданные):',
            ' количество: ' + count,
            ' пути из ограниченного безопасного алфавита: ' + safe,
            ' тип файловой системы: ' + kinds[self.nested_type],
            '',
            'Ограничения:',
            ' • Даже безопасное написание пути не доказывает корректность исключений tar.',
            ' • --exclude и --one-file-system ещё не испытаны; bind-монтирования требуют осторожности.',
            ' • Отсутствие --xattrs/--acls означает, что точное сохранение всех атрибутов не подтверждено.',
            ' • Файловая копия работающей UBIFS не является атомарным снимком.',
            ' • Следующее действие — отдельный тест исключений на ИСКУССТВЕННЫХ данных, не на /data.',
            ' • Полное резервирование /data, физического mtd23 и UBI1_1 не включено.',
            ' • Команд записи, создания архива, монтирования или изменения настроек не выполнялось.',
        ]
        return result


def parse_data_strategy(raw: str) -> DataStrategy:
    if not isinstance(raw, str) or len(raw)>512 or '\x00' in raw:
        raise SafetyError('Неверный объём диагностического ответа tar/монтирования.')
    lines=raw.splitlines()
    if len(lines)!=6 or lines[0]!='START|1' or lines[1] not in ('TAR|present','TAR|empty','TAR|absent') or lines[5]!='END|1':
        raise SafetyError('Неверная структура диагностического ответа tar/монтирования.')
    flags=lines[2].split('|')
    tools=lines[3].split('|')
    sub=lines[4].split('|')
    if len(flags)!=7 or flags[0]!='FLAGS' or len(tools)!=5 or tools[0]!='TOOLS' or len(sub)!=4 or sub[0]!='SUB':
        raise SafetyError('Некорректные поля диагностического ответа.')
    if any(x not in ('yes','no') for x in flags[1:]+tools[1:]):
        raise SafetyError('Недопустимые значения флагов диагностического ответа.')
    if lines[1]!='TAR|present' and any(x!='no' for x in flags[1:]):
        raise SafetyError('Нет справки tar, но показаны возможности.')
    if sub[3] not in ('none','tmpfs','proc','overlay','other','mixed'):
        raise SafetyError('Недопустимый тип вложенного монтирования.')
    if sub[1] == 'many' or sub[2] == 'many':
        if sub[1:]!=['many','many','mixed']:
            raise SafetyError('Противоречивые счётчики монтирований.')
    else:
        for v in sub[1:3]:
            if not v.isascii() or not v.isdigit() or len(v)>2 or (len(v)>1 and v.startswith('0')):
                raise SafetyError('Недопустимый счётчик монтирований.')
        cnt, safe = int(sub[1]), int(sub[2])
        if not (0<=safe<=cnt<=99) or (cnt==0 and sub[3]!='none') or (cnt>0 and sub[3]=='none'):
            raise SafetyError('Противоречивая схема монтирований.')
    return DataStrategy(lines[1][4:], tuple(zip(FEATURES,flags[1:])),
                        tuple(zip(TOOLS,tools[1:])), sub[1],sub[2],sub[3])


def data_strategy_fault(stage: str, exc: Exception) -> SafetyError:
    """No raw exception text, paths, commands, or remote data in user-visible logs.

    Error classes come from a tiny fixed allowlist. Stages are fixed strings set
    by our code, not fields returned by the router.
    """
    known = {'AttributeError', 'TypeError', 'ValueError', 'KeyError',
             'IndexError', 'OSError', 'RuntimeError', 'TimeoutError',
             'SSHException', 'EOFError', 'ConnectionResetError'}
    kind = type(exc).__name__
    if kind not in known:
        kind = 'OtherException'
    return SafetyError(
        f'Внутренний сбой диагностики /data: этап «{stage}», тип {kind}. '
        'Операция остановлена. Пришлите только эту строку журнала; '
        'содержимое /data и пароли не нужны.')

def inspect_data_strategy(session, expected_topology: Topology) -> DataStrategy:
    if not isinstance(expected_topology,Topology):
        raise SafetyError('Сначала проверьте структуру MTD/UBI.')
    try:
        preflight = inspect_data_backup_preflight(session, expected_topology)
    except SafetyError:
        raise
    except Exception as exc:
        raise data_strategy_fault('проверка /data и UBI', exc) from None
    if preflight.data_access!='yes' or preflight.tar_status!='present' or preflight.help_status!='present':
        raise SafetyError('Доступность /data и tar не подтверждена; дополнительная диагностика закрыта.')
    try:
        rc,raw,err=session.run(DATA_STRATEGY_COMMAND,timeout=25,limit=1024)
    except SafetyError:
        raise
    except Exception as exc:
        raise data_strategy_fault('вызов диагностической команды', exc) from None
    if rc!=0 or err:
        raise SafetyError('Диагностика возможностей tar не завершилась (код выполнения или stderr).')
    try:
        report=parse_data_strategy(raw)
        if report.tar_help!='present' or report.submount_count!=preflight.submounts:
            raise SafetyError('tar или количество вложенных монтирований изменились между проверками.')
        return report
    except SafetyError:
        raise
    except Exception as exc:
        raise data_strategy_fault('проверка формата результата', exc) from None
