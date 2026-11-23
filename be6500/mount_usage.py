"""Read-only, redacted mounted-filesystem diagnostics for RN02 1.0.64.

This is NOT an active boot slot oracle. We do not read /proc/cmdline,
NVRAM, configuration files or NAND content, and never execute mount tools.
Only fixed allowlisted labels can leave the router, never raw mount options.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .topology import Topology, inspect_topology

# Only shell builtins; no interpolation of external data into executable text.
# The command does not report raw mount source, target, options, or paths.
MOUNT_USAGE_COMMAND = r'''p19=0; p20=0; p22=0; p23=0
printf 'START|1\n'
while read -r src dst fs opts rest; do
 case "$src" in
  /dev/mtdblock19|/dev/mtd19|mtd19) p19=1;;
  /dev/mtdblock20|/dev/mtd20|mtd20) p20=1;;
  /dev/mtdblock22|/dev/mtd22|mtd22) p22=1;;
  /dev/mtdblock23|/dev/mtd23|mtd23) p23=1;;
 esac
 case "$dst" in
  /) target=root;;
  /rom) target=rom;;
  /overlay) target=overlay;;
  /data) target=data;;
  /cfg) target=cfg;;
  /etc) target=etc;;
  *) continue;;
 esac
 case "$fs" in
  ubifs|squashfs|overlay|jffs2|ext4|tmpfs) ;;
  *) continue;;
 esac
 case "$src" in
  ubi0:kernel|/dev/ubi0_0|ubi0_0|/dev/ubiblock0_0|ubiblock0_0|/dev/mtdblock24) source=ubi0_0;;
  ubi0:ubi_rootfs|/dev/ubi0_1|ubi0_1|/dev/ubiblock0_1|ubiblock0_1|/dev/mtdblock25) source=ubi0_1;;
  ubi1:cfg|/dev/ubi1_1|ubi1_1|/dev/ubiblock1_1|ubiblock1_1|/dev/mtdblock26) source=ubi1_1;;
  /dev/mtdblock19|/dev/mtd19|mtd19) source=mtd19;;
  /dev/mtdblock20|/dev/mtd20|mtd20) source=mtd20;;
  /dev/mtdblock22|/dev/mtd22|mtd22) source=mtd22;;
  /dev/mtdblock23|/dev/mtd23|mtd23) source=mtd23;;
  overlay|overlayfs:/overlay) source=overlayfs;;
  /dev/root|rootfs) source=root_alias;;
  *) source=unknown;;
 esac
 printf 'M|%s|%s|%s\n' "$target" "$fs" "$source"
done < /proc/mounts
printf 'D|19|%s\nD|20|%s\nD|22|%s\nD|23|%s\n' "$p19" "$p20" "$p22" "$p23"
printf 'END|1\n' '''

_TARGETS = {'root', 'rom', 'overlay', 'data', 'cfg', 'etc'}
_FS = {'ubifs', 'squashfs', 'overlay', 'jffs2', 'ext4', 'tmpfs'}
_SOURCES = {'ubi0_0', 'ubi0_1', 'ubi1_1', 'mtd19', 'mtd20', 'mtd22',
            'mtd23', 'overlayfs', 'root_alias', 'unknown'}
_LABEL = {'root': '/', 'rom': '/rom', 'overlay': '/overlay', 'data': '/data',
          'cfg': '/cfg', 'etc': '/etc'}

@dataclass(frozen=True)
class MountUsageReport:
    topology: Topology
    mounts: tuple[tuple[str, str, str], ...]
    direct_mtd: tuple[tuple[int, bool], ...]

    def lines(self) -> list[str]:
        result = [
            'Xiaomi BE6500 RN02 / 1.0.64 — проверка использования системных разделов',
            'ТОЛЬКО ЧТЕНИЕ: /proc/mounts и повторная проверка MTD/UBI через sysfs.',
            'Выводятся только разрешённые обозначения; пути и параметры монтирования не передаются.',
            'Нет чтения содержимого NAND, паролей, SN, NVRAM или /proc/cmdline.',
            '',
            'Подтверждённые связи UBI и физических MTD:',
            ' ubi0 → mtd19 (rootfs)',
            ' ubi1 → mtd23 (overlay)',
            ' mtd20 (rootfs_1) не привязан к UBI в текущем снимке.',
            ' mtd22 (crash) не привязан к UBI в текущем снимке.',
            '',
            'Распознанные монтирования на основных системных точках:',
        ]
        if self.mounts:
            for target, fs, source in self.mounts:
                result.append(f' {_LABEL[target]}: тип={fs}, источник={source}')
        else:
            result.append(' Нет распознанных строк. Это НЕ означает, что разделы не используются.')
        result += ['', 'Прямые упоминания MTD как источника в /proc/mounts:']
        for idx, used in self.direct_mtd:
            result.append(f' mtd{idx}: ' + ('обнаружено' if used else 'не обнаружено'))
        result += [
            '',
            'Ограничения:',
            ' • Данные относятся только к текущей работающей системе, не к загрузчику.',
            ' • Отсутствие записи о mtd20 НЕ доказывает, что он не является запасным слотом.',
            ' • Неизвестный источник остаётся unknown; его назначение не угадывается.',
            ' • Не все точки монтирования и способы доступа к flash отражаются в этом отчёте.',
            ' • Копирование rootfs/rootfs_1/overlay/crash этим выпуском НЕ включено.',
            ' • Ни один раздел, пароль или настройка роутера не изменялись.',
        ]
        return result


def parse_mount_usage(raw: str, topology: Topology) -> MountUsageReport:
    if not isinstance(topology, Topology):
        raise SafetyError('Нет подтверждённой карты MTD/UBI.')
    if not raw or len(raw) > 8192 or '\x00' in raw:
        raise SafetyError('Неожиданный объём данных /proc/mounts.')
    lines = raw.splitlines()
    if len(lines) < 6 or lines[0] != 'START|1' or lines[-1] != 'END|1':
        raise SafetyError('Снимок монтирований неполный.')
    mounts: list[tuple[str, str, str]] = []
    direct: dict[int, bool] = {}
    for line in lines[1:-1]:
        parts = line.split('|')
        if len(parts) == 4 and parts[0] == 'M':
            _, target, fs, source = parts
            if target not in _TARGETS or fs not in _FS or source not in _SOURCES:
                raise SafetyError('Неожиданные метаданные точки монтирования.')
            if (target, fs, source) in mounts:
                raise SafetyError('Повторяющаяся запись монтирования.')
            mounts.append((target, fs, source))
            if len(mounts) > 20:
                raise SafetyError('Слишком много записей монтирования.')
        elif len(parts) == 3 and parts[0] == 'D':
            _, idx, present = parts
            if idx not in ('19', '20', '22', '23') or present not in ('0', '1') or int(idx) in direct:
                raise SafetyError('Неверная строка проверки прямых MTD.')
            direct[int(idx)] = present == '1'
        else:
            raise SafetyError('Неожиданная строка в снимке монтирований.')
    if set(direct) != {19, 20, 22, 23}:
        raise SafetyError('Не все контрольные флаги MTD прочитаны.')
    return MountUsageReport(topology, tuple(mounts), tuple(sorted(direct.items())))


def inspect_mount_usage(session, expected_topology: Topology) -> MountUsageReport:
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала проверьте структуру MTD/UBI.')
    fresh = inspect_topology(session, expected_topology.plan.layout_fingerprint)
    if (fresh.mtd_types != expected_topology.mtd_types or
            fresh.ubi_devices != expected_topology.ubi_devices or
            fresh.ubi_volumes != expected_topology.ubi_volumes or
            fresh.ubi_devices != ((0, 19), (1, 23)) or
            fresh.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')) or
            any(fresh.type_for(n) != 'nand' for n in (19, 20, 22, 23)) or
            any(fresh.type_for(n) != 'ubi' for n in (24, 25, 26))):
        raise SafetyError('Схема NAND/UBI изменилась или не подтверждена. Диагностика остановлена.')
    expected = {19: ('rootfs', 44040192), 20: ('rootfs_1', 44040192),
                22: ('crash', 524288), 23: ('overlay', 28049408)}
    for idx, (name, size) in expected.items():
        part = next((p for p in fresh.plan.partitions if p.number == idx), None)
        if not part or part.name != name or part.size != size:
            raise SafetyError('Карта размеров системных MTD отличается от реального RN02.')
    rc, raw, _ = session.run(MOUNT_USAGE_COMMAND, timeout=20, limit=10 * 1024)
    if rc != 0:
        raise SafetyError('Не удалось прочитать /proc/mounts.')
    return parse_mount_usage(raw, fresh)
