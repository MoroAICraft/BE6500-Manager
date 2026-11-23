"""Minimal inspection of the local nanddump help text on an approved RN02.

No device path or user-provided data appears in the remote command. We execute
only `nanddump --help </dev/null` and never launch a dump operation. The command
classifies option *mentions* on the router, returning no raw help text.
Even a mentioned option has not yet been proven correct or safe to use.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .nand_tools import NandToolsReport, inspect_nand_tools
from .topology import Topology

OPTIONS = ('bb', 'omitoob', 'noecc', 'start', 'length', 'file')

# No user input is interpolated. The help's raw stdout/stderr is captured by
# the REMOTE shell and only hard-coded classification tokens are emitted.
# The utility gets no MTD device argument and cannot start a dump by design.
NAND_CAPABILITIES_COMMAND = r'''printf 'START|1\n'
if command -v nanddump >/dev/null 2>&1; then
 help_text=$(nanddump --help </dev/null 2>&1)
 if [ -n "$help_text" ]; then status=available; else status=empty; fi
else
 help_text=''
 status=missing
fi
printf 'H|%s\n' "$status"
for opt in bb omitoob noecc start length file; do
 found=not_seen
 if [ "$status" = available ]; then
  case "$opt" in
   bb) case "$help_text" in *--bb* ) found=seen;; esac;;
   omitoob) case "$help_text" in *--omitoob* ) found=seen;; esac;;
   noecc) case "$help_text" in *--noecc* ) found=seen;; esac;;
   start) case "$help_text" in *--start* ) found=seen;; esac;;
   length) case "$help_text" in *--length* ) found=seen;; esac;;
   file) case "$help_text" in *--file* ) found=seen;; esac;;
  esac
 fi
 printf 'O|%s|%s\n' "$opt" "$found"
done
printf 'END|1\n' '''

@dataclass(frozen=True)
class NandCapabilitiesReport:
    tools: NandToolsReport
    help_status: str
    options: tuple[tuple[str, str], ...]

    def lines(self) -> list[str]:
        labels = {
            'bb': 'Режимы плохих блоков (--bb)',
            'omitoob': 'Пропуск OOB (--omitoob)',
            'noecc': 'Чтение без ECC (--noecc)',
            'start': 'Начальное смещение (--start)',
            'length': 'Длина чтения (--length)',
            'file': 'Файл вывода (--file)',
        }
        status_text = {
            'available': 'непустой ответ на --help получен',
            'empty': 'справка не получена (вывод пуст)',
            'missing': 'nanddump не обнаружен в PATH',
        }
        display = {
            'seen': 'указан в справке (ещё НЕ проверен)',
            'not_seen': 'не найден в справке; поддержка НЕ подтверждена',
        }
        result = [
            'Xiaomi BE6500 RN02 / 1.0.64 — возможности nanddump (без копирования)',
            'Запускается ТОЛЬКО nanddump --help, без пути устройства и без открытия NAND.',
            'Сырой вывод справки не передаётся на ПК: только разрешённые признаки.',
            'Изменения NVRAM, прошивки, загрузочных флагов и SSH не выполняются.',
            '',
            'Справка nanddump: ' + status_text[self.help_status],
            '',
            'Упоминания параметров в справке:',
        ]
        for name, value in self.options:
            result.append(' ' + labels[name] + ': ' + display[value])
        result += [
            '',
            'Ограничения:',
            ' • Строка в справке не гарантирует, что опция реализована правильно.',
            ' • Отсутствие в справке не доказывает отсутствие короткого эквивалента.',
            ' • nanddump пока НЕ использовался для чтения NAND и резервного копирования.',
            ' • Операции записи, attach/detach UBI, переключения слотов запрещены.',
            ' • Режимы rootfs/rootfs_1/overlay/crash остаются заблокированными.',
        ]
        return result


def parse_nand_capabilities(raw: str, tools: NandToolsReport) -> NandCapabilitiesReport:
    if not isinstance(tools, NandToolsReport):
        raise SafetyError('Нет проверенных сведений об инструментах NAND.')
    if not isinstance(raw, str) or not raw or len(raw) > 1024 or '\x00' in raw:
        raise SafetyError('Неверный объём ответа справки nanddump.')
    lines = raw.splitlines()
    if len(lines) != len(OPTIONS) + 3 or lines[0] != 'START|1' or lines[-1] != 'END|1':
        raise SafetyError('Ответ о параметрах nanddump неполный.')
    status_line = lines[1].split('|')
    if len(status_line) != 2 or status_line[0] != 'H' or status_line[1] not in ('available', 'empty', 'missing'):
        raise SafetyError('Неизвестное состояние справки nanddump.')
    status = status_line[1]
    if status == 'missing' and dict(tools.tools)['nanddump']:
        raise SafetyError('Наличие nanddump изменилось во время диагностики.')
    if status != 'missing' and not dict(tools.tools)['nanddump']:
        raise SafetyError('Неожиданное появление nanddump во время диагностики.')
    options = []
    for expected, line in zip(OPTIONS, lines[2:-1]):
        parts = line.split('|')
        if len(parts) != 3 or parts[0] != 'O' or parts[1] != expected or parts[2] not in ('seen', 'not_seen'):
            raise SafetyError('Некорректная строка параметра nanddump.')
        if status != 'available' and parts[2] != 'not_seen':
            raise SafetyError('Параметр не мог быть подтверждён без справки.')
        options.append((expected, parts[2]))
    return NandCapabilitiesReport(tools, status, tuple(options))


def inspect_nand_capabilities(session, expected_topology: Topology) -> NandCapabilitiesReport:
    # Every request rechecks root, exact MTD/UBI, mounts and tool availability.
    # No NAND device ever needs to be opened for this step.
    tools = inspect_nand_tools(session, expected_topology)
    rc, raw, _ = session.run(NAND_CAPABILITIES_COMMAND, timeout=20, limit=2048)
    if rc != 0:
        raise SafetyError('Справка nanddump не проверена (команда диагностики не завершилась).')
    return parse_nand_capabilities(raw, tools)
