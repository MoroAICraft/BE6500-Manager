"""Read-only, minimized boot-environment hints for Xiaomi BE6500 RN02.

Read only four fixed, non-secret boot flag names. Never expose raw NVRAM output;
all values are classified by the remote shell and validated again locally.
This does NOT prove which slot will boot next, and does not invoke any
setenv/write/boot commands. /proc/cmdline and firmware partitions are not read.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .mount_usage import inspect_mount_usage, MountUsageReport
from .topology import Topology

BOOT_KEYS = ('flag_last_success', 'flag_boot_rootfs',
             'flag_try_sys1_failed', 'flag_try_sys2_failed')

# These names are literals and cannot be influenced by user input or NVRAM.
# Even if NVRAM contains control characters or secrets under a flag, the shell
# emits only a strictly allowlisted value. No nvram show or dump.
BOOT_FLAGS_COMMAND = r'''printf 'START|1\n'
if command -v nvram >/dev/null 2>&1; then
 for k in flag_last_success flag_boot_rootfs flag_try_sys1_failed flag_try_sys2_failed; do
  if v=$(nvram get "$k" 2>/dev/null); then
   case "$k" in
    flag_last_success|flag_boot_rootfs)
     case "$v" in 0|1) out="$v";; '') out=missing;; *) out=unknown;; esac;;
    *)
     case "$v" in [0-9]|[0-9][0-9]) out="$v";; '') out=missing;; *) out=unknown;; esac;;
   esac
  else
   out=unavailable
  fi
  printf 'F|%s|%s\n' "$k" "$out"
 done
else
 for k in flag_last_success flag_boot_rootfs flag_try_sys1_failed flag_try_sys2_failed; do
  printf 'F|%s|unavailable\n' "$k"
 done
fi
printf "END|1\n"'''


@dataclass(frozen=True)
class BootFlagsReport:
    mounts: MountUsageReport
    flags: tuple[tuple[str, str], ...]

    def lines(self) -> list[str]:
        mapping = dict(self.flags)
        lines = [
            'Xiaomi BE6500 RN02 / 1.0.64 — загрузочные флаги (без изменения)',
            'ТОЛЬКО ЧТЕНИЕ: четыре фиксированных ключа nvram get; /proc/mounts и sysfs.',
            'Значения фильтруются: выводятся только 0/1, счётчики 0–99 или состояние недоступности.',
            'SN, пароли, полный NVRAM, /proc/cmdline и содержимое NAND не читаются.',
            '',
            'Подтверждённые связи в работающей системе:',
            ' ubi0 → mtd19 (rootfs); ubi1 → mtd23 (overlay).',
            ' mtd20 (rootfs_1) сейчас не присоединён к UBI.',
            ' Корень / использует ubi0_1: ' +
              ('подтверждено /proc/mounts' if ('root', 'squashfs', 'ubi0_1') in self.mounts.mounts
               else 'не подтверждено в распознанных монтированиях'),
            '',
            'Загрузочные флаги (текущие значения; не команда на смену слота):',
        ]
        label = {
            'flag_last_success': 'флаг последнего удачного слота',
            'flag_boot_rootfs': 'текущее указание на слот',
            'flag_try_sys1_failed': 'счётчик неудач системы 1',
            'flag_try_sys2_failed': 'счётчик неудач системы 2',
        }
        for key in BOOT_KEYS:
            value = mapping[key]
            shown = {'missing':'отсутствует','unavailable':'недоступен','unknown':'не распознан'}.get(value, value)
            lines.append(f' {key} ({label[key]}): {shown}')
        lines.extend([
            '',
            'Ограничения:',
            ' • Это снимок флагов NVRAM в работающей системе, а не вывод загрузчика.',
            ' • Совпадение или расхождение флагов не доказывает результат следующей загрузки.',
            ' • Загруженную сейчас систему связываем с mtd19 только по UBI и монтированию.',
            ' • Для следующего резервирования запись во flash и смена слота не требуются.',
            ' • Эта диагностика не копирует rootfs, rootfs_1, overlay или crash.',
            ' • Никаких изменений NVRAM, паролей, SSH и загрузчика не выполняется.',
        ])
        return lines


def parse_boot_flags(raw: str, mounts: MountUsageReport) -> BootFlagsReport:
    if not isinstance(mounts, MountUsageReport):
        raise SafetyError('Сначала проверьте использование MTD/UBI.')
    if not isinstance(raw, str) or not raw or len(raw) > 1024 or '\x00' in raw:
        raise SafetyError('Неожиданный объём ответа загрузочных флагов.')
    lines = raw.splitlines()
    if len(lines) != 6 or lines[0] != 'START|1' or lines[-1] != 'END|1':
        raise SafetyError('Ответ загрузочных флагов неполный.')
    found = []
    for i, key in enumerate(BOOT_KEYS):
        part = lines[i+1].split('|')
        if len(part) != 3 or part[0] != 'F' or part[1] != key:
            raise SafetyError('Неверный формат загрузочных флагов.')
        value = part[2]
        if value not in ('missing', 'unavailable', 'unknown'):
            if key in BOOT_KEYS[:2]:
                valid = value in ('0','1')
            else:
                valid = value.isascii() and value.isdecimal() and 1 <= len(value) <= 2
                if valid and len(value)>1 and value.startswith('0'):
                    valid = False
            if not valid:
                raise SafetyError('Недопустимое значение загрузочного флага.')
        found.append((key, value))
    return BootFlagsReport(mounts, tuple(found))


def inspect_boot_flags(session, expected_topology: Topology) -> BootFlagsReport:
    # This performs the entire previously tested MTD/UBI and mount preflight.
    mounts = inspect_mount_usage(session, expected_topology)
    rc, raw, _ = session.run(BOOT_FLAGS_COMMAND, timeout=20, limit=2048)
    if rc != 0:
        raise SafetyError('Не удалось проверить загрузочные флаги.')
    return parse_boot_flags(raw, mounts)
