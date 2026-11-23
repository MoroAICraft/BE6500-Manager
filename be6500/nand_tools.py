"""Read-only NAND-tool capability check for RN02 1.0.64.

No NAND or NVRAM reads. Only command existence and character/block-device
file-type checks; no dump utilities or device nodes are opened or executed.
The sole exception is `busybox --list`, which lists applets without accessing
NAND; the full listing is never returned to the client.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .mount_usage import MountUsageReport, inspect_mount_usage
from .topology import Topology

TOOL_NAMES = ('nanddump', 'mtdinfo', 'ubinfo', 'busybox_nanddump')
DEVICE_NAMES = ('mtd19', 'mtdblock19', 'mtd20', 'mtdblock20', 'mtd23', 'mtdblock23')

# Fixed strings only: no secrets, paths, environment variables or arbitrary
# command output ever leave the router. `busybox --list` is not a NAND operation.
# Note: `command -v` tests PATH availability, not functionality of a utility.
NAND_TOOLS_COMMAND = r'''printf 'START|1\n'
for t in nanddump mtdinfo ubinfo; do
 if command -v "$t" >/dev/null 2>&1; then s=found; else s=notfound; fi
 printf 'T|%s|%s\n' "$t" "$s"
done
if command -v busybox >/dev/null 2>&1 && command -v grep >/dev/null 2>&1; then
 if busybox --list 2>/dev/null | grep -qx nanddump; then s=found; else s=notfound; fi
else
 s=notfound
fi
printf 'T|busybox_nanddump|%s\n' "$s"
for n in 19 20 23; do
 if [ -c "/dev/mtd$n" ]; then s=found; else s=notfound; fi
 printf 'D|mtd%s|%s\n' "$n" "$s"
 if [ -b "/dev/mtdblock$n" ]; then s=found; else s=notfound; fi
 printf 'D|mtdblock%s|%s\n' "$n" "$s"
done
printf 'END|1\n' '''


@dataclass(frozen=True)
class NandToolsReport:
    mounts: MountUsageReport
    tools: tuple[tuple[str, bool], ...]
    devices: tuple[tuple[str, bool], ...]

    def lines(self) -> list[str]:
        tools = dict(self.tools)
        devs = dict(self.devices)
        result = [
            'Xiaomi BE6500 RN02 / 1.0.64 — доступность средств чтения NAND',
            'ТОЛЬКО ЧТЕНИЕ: типы файлов /dev/mtd* и наличие команд в PATH.',
            'Вызов busybox --list выполняет лишь проверку списка встроенных команд.',
            'Утилиты nanddump, mtdinfo и ubinfo НЕ запускаются.',
            'Никакие NAND-устройства не открываются; флеш-память не читается.',
            '',
            'Подтверждённая схема работающей системы:',
            ' ubi0 → mtd19 (rootfs), корень /: ' +
              ('ubi0_1' if ('root', 'squashfs', 'ubi0_1') in self.mounts.mounts else 'не определён'),
            ' ubi1 → mtd23 (overlay); mtd20 не подключён к UBI.',
            '',
            'Наличие NAND-инструментов:',
        ]
        for key, label in (
            ('nanddump', 'nanddump в PATH'),
            ('busybox_nanddump', 'nanddump как applet BusyBox'),
            ('mtdinfo', 'mtdinfo в PATH'),
            ('ubinfo', 'ubinfo в PATH'),
        ):
            result.append(f' {label}: ' + ('обнаружен' if tools[key] else 'не обнаружен'))
        result += ['', 'Типы устройств /dev (без открытия):']
        for key in DEVICE_NAMES:
            kind = 'символьное' if key.startswith('mtd') and not key.startswith('mtdblock') else 'блочное'
            result.append(f' /dev/{key}: ' + (f'{kind} устройство обнаружено' if devs[key]
                                                else f'{kind} устройство не обнаружено'))
        result += [
            '',
            'Ограничения:',
            ' • Наличие команды не доказывает, что она запускается или поддерживает нужные параметры.',
            ' • «Не обнаружен» означает только отсутствие в проверенном PATH или списке BusyBox.',
            ' • Наличие устройства не доказывает возможность его безопасного чтения.',
            ' • Для NAND требуется учитывать ECC и плохие блоки; dd/mtdblock — не готовый образ восстановления.',
            ' • Этот отчёт НЕ разрешает резервирование rootfs/rootfs_1/overlay/crash.',
            ' • Никаких изменений NVRAM, слота, пароля, SSH и содержимого flash.',
        ]
        return result


def parse_nand_tools(raw: str, mounts: MountUsageReport) -> NandToolsReport:
    if not isinstance(mounts, MountUsageReport):
        raise SafetyError('Нет проверенной схемы использования MTD/UBI.')
    if not isinstance(raw, str) or not raw or len(raw) > 1024 or '\x00' in raw:
        raise SafetyError('Некорректный объём сведений об инструментах NAND.')
    expected = (tuple(('T', name) for name in TOOL_NAMES) +
                tuple(('D', name) for name in DEVICE_NAMES))
    lines = raw.splitlines()
    if len(lines) != len(expected) + 2 or lines[0] != 'START|1' or lines[-1] != 'END|1':
        raise SafetyError('Неполный ответ о доступности NAND-инструментов.')
    tools, devs = [], []
    for line, (prefix, name) in zip(lines[1:-1], expected):
        chunks = line.split('|')
        if (len(chunks) != 3 or chunks[0] != prefix or chunks[1] != name
                or chunks[2] not in ('found', 'notfound')):
            raise SafetyError('Неизвестные или повторные данные об инструментах NAND.')
        entry = (name, chunks[2] == 'found')
        (tools if prefix == 'T' else devs).append(entry)
    return NandToolsReport(mounts, tuple(tools), tuple(devs))


def inspect_nand_tools(session, expected_topology: Topology) -> NandToolsReport:
    # Mount preflight already validates UID 0, exact model-dependent MTD sizes,
    # UBI topology and the current /proc/mounts snapshot.
    mounts = inspect_mount_usage(session, expected_topology)
    rc, raw, _ = session.run(NAND_TOOLS_COMMAND, timeout=20, limit=2048)
    if rc != 0:
        raise SafetyError('Не удалось проверить наличие NAND-инструментов.')
    return parse_nand_tools(raw, mounts)
