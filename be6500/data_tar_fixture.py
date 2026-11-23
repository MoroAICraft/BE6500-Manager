"""Fail-closed real tar exclusion test with tiny SYNTHETIC files in verified tmpfs.

This test deliberately does NOT touch /data, its content, MTD, UBI volumes,
NVRAM, boot flags or mount settings. It makes a disposable fixture ONLY if
/proc/mounts confirms that /tmp is itself a tmpfs mount and not a symlink.
The result sent to the PC is a fixed, bounded set of status tokens, never paths.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .topology import Topology
from .data_backup_strategy import inspect_data_strategy

# Only static fixture names are used, never the actual nested mount paths.
# No `tar x` or real /data path is used in this command.
DATA_TAR_FIXTURE_COMMAND = r'''printf 'START|1\n'
ram=no
while read -r src dst fs opts extra; do
 if [ "$dst" = /tmp ] && [ "$fs" = tmpfs ]; then ram=yes; fi
done < /proc/mounts
if [ "$ram" != yes ] || [ -L /tmp ] || [ ! -d /tmp ] || [ ! -w /tmp ] || [ ! -x /tmp ]; then
 printf 'TMPFS|no\nTEST|not_run\nCLEAN|not_needed\nEND|1\n'
 exit 0
fi
printf 'TMPFS|yes\n'
if ! command -v mktemp >/dev/null 2>&1; then
 printf 'TEST|not_run\nCLEAN|not_needed\nEND|1\n'
 exit 0
fi
umask 077
work=$(mktemp -d /tmp/be6500-tarcheck.XXXXXXXX 2>/dev/null)
if [ -z "$work" ]; then
 printf 'TEST|not_run\nCLEAN|not_needed\nEND|1\n'
 exit 0
fi
case "$work" in
 /tmp/be6500-tarcheck.*) : ;;
 *) printf 'TEST|fail\nCLEAN|no\nEND|1\n'; exit 0 ;;
esac
suffix=${work#/tmp/be6500-tarcheck.}
case "$suffix" in
 *[!A-Za-z0-9]*|'') printf 'TEST|fail\nCLEAN|no\nEND|1\n'; exit 0 ;;
esac
if [ "${#suffix}" -ne 8 ]; then
 printf 'TEST|fail\nCLEAN|no\nEND|1\n'
 exit 0
fi
if [ ! -d "$work" ] || [ -L "$work" ]; then
 printf 'TEST|fail\nCLEAN|no\nEND|1\n'
 exit 0
fi
trap 'if [ -n "$work" ]; then rm -rf -- "$work" >/dev/null 2>&1; fi' 0
trap 'exit 1' 1 2 3 15
result=fail
if mkdir -p "$work/fixture/data/submount/deep" "$work/fixture/data/sibling" 2>/dev/null &&
   printf 'keep\n' > "$work/fixture/data/keep.txt" &&
   printf 'keep nested\n' > "$work/fixture/data/sibling/visible.txt" &&
   printf 'exclude\n' > "$work/fixture/data/submount/deep/secret.txt"; then
 # Exactly the kind of relative path an archive rooted at / would see:
 # data/submount. Test tar itself, not its help text. All bytes stay in tmpfs.
 if tar -cf "$work/test.tar" --exclude='data/submount' -C "$work/fixture" data >/dev/null 2>&1 &&
    tar -tf "$work/test.tar" > "$work/list.txt" 2>/dev/null; then
  keep=no; nested=no; leaked=no; unknown=no
  while IFS= read -r entry; do
   case "$entry" in
    data|data/|data/sibling|data/sibling/) : ;;
    data/keep.txt) keep=yes ;;
    data/sibling/visible.txt) nested=yes ;;
    data/submount|data/submount/|data/submount/*) leaked=yes ;;
    *) unknown=yes ;;
   esac
  done < "$work/list.txt"
  if [ "$keep" = yes ] && [ "$nested" = yes ] &&
     [ "$leaked" = no ] && [ "$unknown" = no ]; then result=pass; fi
 fi
fi
clean=no
if rm -rf -- "$work" >/dev/null 2>&1 && [ ! -e "$work" ]; then clean=yes; fi
work=''
printf 'TEST|%s\nCLEAN|%s\nEND|1\n' "$result" "$clean" '''


@dataclass(frozen=True)
class TarFixtureReport:
    tmpfs: str
    result: str
    cleaned: str

    def lines(self) -> list[str]:
        status = {
            'pass': 'успешно: тестовые файлы включены, вложенный каталог исключён',
            'fail': 'НЕ пройдено: tar или исключение сработали не так, как ожидалось',
            'not_run': 'не выполнялся (нет безопасных условий или mktemp)',
        }
        clean = {'yes': 'подтверждено', 'no': 'не подтверждено — проверить временный tmpfs',
                 'not_needed': 'временные данные не создавались'}
        return [
            'Xiaomi BE6500 RN02 / 1.0.64 — испытание tar --exclude на искусственных данных',
            'ВНИМАНИЕ: создаются маленькие ВРЕМЕННЫЕ файлы только в подтверждённом /tmp (tmpfs),',
            'а затем удаляются. Записи в NAND, чтения /data и создания копии /data НЕТ.',
            'Имена реальных вложенных монтирований не считываются и не раскрываются.',
            '',
            'Проверка, что /tmp — отдельный tmpfs: ' + ('да' if self.tmpfs=='yes' else 'нет'),
            'Испытание исключения подкаталога: ' + status[self.result],
            'Удаление искусственных данных: ' + clean[self.cleaned],
            '',
            'Ограничения:',
            ' • Успех теста проверяет поведение tar только для искусственных файлов.',
            ' • Вложенное МОНТИРОВАНИЕ здесь не создаётся: bind-mount не проверен.',
            ' • Поддержка ACL, xattrs, владельцев и консистентность работающей UBIFS не подтверждены.',
            ' • Даже успешная проверка не разрешает архивировать реальную /data.',
            ' • Резервирование mtd19/mtd23 и активной ubi1_1 остаётся заблокированным.',
            ' • Никаких команд монтирования, сброса, прошивки или смены загрузочных флагов.',
        ]


def parse_tar_fixture(raw: str) -> TarFixtureReport:
    if not isinstance(raw, str) or len(raw)>192 or '\x00' in raw:
        raise SafetyError('Недопустимый объём ответа испытания tar.')
    lines=raw.splitlines()
    if len(lines)!=5 or lines[0]!='START|1' or lines[4]!='END|1':
        raise SafetyError('Неполный ответ испытания tar.')
    if lines[1] not in ('TMPFS|yes','TMPFS|no') or lines[2] not in (
            'TEST|pass','TEST|fail','TEST|not_run') or lines[3] not in (
            'CLEAN|yes','CLEAN|no','CLEAN|not_needed'):
        raise SafetyError('Некорректные или неразрешённые данные испытания tar.')
    ram=lines[1][6:]
    result=lines[2][5:]
    cleaned=lines[3][6:]
    if (ram=='no' and (result!='not_run' or cleaned!='not_needed')) or (
        result=='pass' and (ram!='yes' or cleaned!='yes')) or (
        result=='not_run' and cleaned!='not_needed') or (
        result=='fail' and cleaned=='not_needed'):
        raise SafetyError('Противоречивые показатели испытания tar.')
    return TarFixtureReport(ram,result,cleaned)


def inspect_tar_fixture(session, expected_topology: Topology) -> TarFixtureReport:
    """Test real installed tar without ever consulting the contents of /data."""
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала проверьте структуру MTD/UBI.')
    before=inspect_data_strategy(session, expected_topology)
    features=dict(before.features)
    if before.tar_help!='present' or features.get('exclude')!='yes' or (
        before.submount_count!='1' or before.simple_mount_count!='1'):
        raise SafetyError('Предварительная диагностика исключений изменилась или неполна.')
    rc, raw, err = session.run(DATA_TAR_FIXTURE_COMMAND, timeout=40, limit=512)
    if rc!=0 or err:
        raise SafetyError('Испытание искусственных данных завершилось ошибкой. /data не затронута.')
    report=parse_tar_fixture(raw)
    if report.cleaned=='no':
        raise SafetyError('Удаление тестовых данных из tmpfs не подтверждено; копирование закрыто.')
    return report
