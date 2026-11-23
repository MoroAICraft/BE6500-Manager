"""Read-only preflight for a possible file-level backup of live /data (UBIFS).

Does not enumerate or read files in /data; not a consistency snapshot.
Never starts tar in create/extract mode and never touches /dev/mtd /dev/ubi.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .topology import Topology
from .ubi_live import inspect_live_ubi

# The only external executable is `tar --help` (which cannot create/extract archives).
# All shell output is generated from fixed, allowlisted status values. No arbitrary
# /data paths, tar help text, filenames or mount options reach the Windows PC.
DATA_BACKUP_PREFLIGHT_COMMAND = r'''printf 'START|1\n'
if [ -d /data ] && [ -r /data ] && [ -x /data ]; then accessible=yes
else accessible=no
fi
printf 'DATA|%s\n' "$accessible"
if command -v tar >/dev/null 2>&1; then
 help=$(tar --help 2>&1)
 if [ -n "$help" ]; then help_status=present; else help_status=empty; fi
 flag_numeric=no; flag_onefs=no; flag_xattrs=no; flag_acls=no
 case "$help" in *--numeric-owner*) flag_numeric=yes;; esac
 case "$help" in *--one-file-system*) flag_onefs=yes;; esac
 case "$help" in *--xattrs*) flag_xattrs=yes;; esac
 case "$help" in *--acls*) flag_acls=yes;; esac
 printf 'TAR|present|%s\n' "$help_status"
 printf 'FLAGS|%s|%s|%s|%s\n' "$flag_numeric" "$flag_onefs" "$flag_xattrs" "$flag_acls"
else
 printf 'TAR|absent|unavailable\n'
 printf 'FLAGS|no|no|no|no\n'
fi
count=0
while read -r src dst fs opts extra; do
 case "$dst" in
  /data/*)
   count=$((count + 1))
   if [ "$count" -ge 100 ]; then count=100; fi;;
 esac
done < /proc/mounts
if [ "$count" -eq 100 ]; then count=many; fi
printf 'SUBMOUNTS|%s\n' "$count"
printf 'END|1\n' '''

@dataclass(frozen=True)
class DataBackupPreflight:
    data_access: str
    tar_status: str
    help_status: str
    capabilities: tuple[tuple[str,str], ...]
    submounts: str

    def lines(self) -> list[str]:
        flags = dict(self.capabilities)
        label = {'yes':'есть упоминание в справке', 'no':'не упоминается в проверенной справке'}
        count = '100 или более' if self.submounts == 'many' else self.submounts
        result = [
            'Xiaomi BE6500 RN02 / 1.0.64 — подготовка файлового резервирования /data',
            'ТОЛЬКО ДИАГНОСТИКА: /proc/mounts, проверка прав доступа к каталогу и tar --help.',
            'Содержимое /data, имена файлов и исходный текст tar --help не читаются и не передаются.',
            'Архивирование, копирование и чтение NAND не выполняются.',
            '',
            'Подтверждено по работающей системе:',
            ' /: SquashFS, ubi0_1, ro',
            ' /data: UBIFS, ubi1_1, rw',
            ' ubi1 → mtd23 (активный физический контейнер)',
            '',
            'Результаты проверки:',
            ' Каталог /data доступен для обхода: ' + ('да' if self.data_access=='yes' else 'нет'),
            ' tar в PATH: ' + ('обнаружен' if self.tar_status=='present' else 'не обнаружен'),
            ' Ответ tar --help: ' + {'present':'получен','empty':'пуст','unavailable':'недоступен'}[self.help_status],
            ' Вложенные точки монтирования под /data: ' + count,
            ' Параметры, упомянутые в справке tar (НЕ проверены в действии):',
            '  --numeric-owner: ' + label[flags['numeric_owner']],
            '  --one-file-system: ' + label[flags['one_file_system']],
            '  --xattrs: ' + label[flags['xattrs']],
            '  --acls: ' + label[flags['acls']],
            '',
            'Ограничения:',
            ' • Отсутствие параметра в справке не исключает короткий или другой эквивалент.',
            ' • Права доступа к /data не гарантируют чтение каждого файла.',
            ' • Вложенные монтирования могут потребовать исключений; их имена не раскрываются.',
            ' • Файловая копия работающей UBIFS не является согласованным снимком.',
            ' • Даже два совпавших архива не доказывают отсутствие изменявшихся между чтениями файлов.',
            ' • Для восстановления потребуются отдельные проверки прав, ссылок, владельцев и атрибутов.',
            ' • mtd19, mtd23, ubi1_1, загрузочные флаги и пароль не изменяются.',
            ' • В этом выпуске никакой способ копирования /data не включён.',
        ]
        return result


def parse_data_backup_preflight(raw: str) -> DataBackupPreflight:
    if not isinstance(raw,str) or len(raw) > 512 or '\x00' in raw:
        raise SafetyError('Неожиданный размер ответа диагностической команды /data.')
    lines = raw.splitlines()
    if len(lines)!=6 or lines[0]!='START|1' or lines[-1]!='END|1':
        raise SafetyError('Неполный диагностический ответ /data.')
    if not lines[1].startswith('DATA|') or not lines[2].startswith('TAR|') or not lines[3].startswith('FLAGS|') or not lines[4].startswith('SUBMOUNTS|'):
        raise SafetyError('Неверный формат метаданных /data.')
    access=lines[1].split('|')
    tar=lines[2].split('|')
    flags=lines[3].split('|')
    mounts=lines[4].split('|')
    if len(access)!=2 or access[1] not in ('yes','no') or len(tar)!=3 or len(flags)!=5 or len(mounts)!=2:
        raise SafetyError('Неверные значения метаданных /data.')
    if tar[1:] not in (['present','present'],['present','empty'],['absent','unavailable']):
        raise SafetyError('Неожиданный ответ архиватора.')
    if any(flag not in ('yes','no') for flag in flags[1:]):
        raise SafetyError('Неверные флаги возможностей архиватора.')
    if tar[1]=='absent' and any(flag!='no' for flag in flags[1:]):
        raise SafetyError('Возможности tar не подтверждены.')
    if mounts[1]!='many' and (not mounts[1].isascii() or not mounts[1].isdigit() or
                              len(mounts[1])>2 or (len(mounts[1])>1 and mounts[1][0]=='0') or
                              not 0<=int(mounts[1])<=99):
        raise SafetyError('Неверное количество вложенных монтирований.')
    features=tuple(zip(('numeric_owner','one_file_system','xattrs','acls'),flags[1:]))
    return DataBackupPreflight(access[1],tar[1],tar[2],features,mounts[1])


def inspect_data_backup_preflight(session, expected_topology: Topology) -> DataBackupPreflight:
    if not isinstance(expected_topology,Topology):
        raise SafetyError('Сначала проверьте структуру MTD/UBI.')
    report=inspect_live_ubi(session,expected_topology)
    if (report.mounts != (('root','squashfs','ubi0_1','ro'), ('data','ubifs','ubi1_1','rw')) or
            dict(report.devices).get('ubi1_1') != 'char' or
            expected_topology.ubi_devices != ((0,19),(1,23)) or
            expected_topology.type_for(23) != 'nand'):
        raise SafetyError('Работающая система изменилась; /data не проверяем.')
    rc,raw,stderr=session.run(DATA_BACKUP_PREFLIGHT_COMMAND,timeout=25,limit=1024)
    if rc!=0 or stderr:
        raise SafetyError('Диагностика доступности /data не завершилась.')
    result=parse_data_backup_preflight(raw)
    return result
