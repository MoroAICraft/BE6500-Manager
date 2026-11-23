"""Strictly read-only mounted UBI volume preflight for Xiaomi RN02 1.0.64.

Only /proc/mounts and device-node file-type tests. No raw filesystem paths,
mount options, config files, or device contents leave the router. Never
mount, freeze, attach, detach, open UBI nodes, or change the filesystem.
"""
from __future__ import annotations
from dataclasses import dataclass
from .core import SafetyError
from .topology import Topology
from .mount_usage import inspect_mount_usage

# POSIX shell built-ins and -c/-b/-e file type checks only. Never calls
# nanddump, UBI, mount, cat, dd or any NAND utility.
LIVE_UBI_COMMAND = r'''printf 'START|1\n'
while read -r src dst fs opts rest; do
 case "$dst" in
  /) target=root;;
  /data) target=data;;
  *) continue;;
 esac
 case "$src" in
  ubi0:ubi_rootfs|/dev/ubi0_1|ubi0_1|/dev/ubiblock0_1|ubiblock0_1|/dev/mtdblock25) source=ubi0_1;;
  ubi1:cfg|/dev/ubi1_1|ubi1_1|/dev/ubiblock1_1|ubiblock1_1|/dev/mtdblock26) source=ubi1_1;;
  *) source=unknown;;
 esac
 case "$fs" in
  ubifs|squashfs) typ="$fs";;
  *) typ=other;;
 esac
 mode=unknown
 case ",$opts," in
  *,ro,*) mode=ro;;
 esac
 case ",$opts," in
  *,rw,*) if [ "$mode" = ro ]; then mode=unknown; else mode=rw; fi;;
 esac
 printf 'M|%s|%s|%s|%s\n' "$target" "$typ" "$source" "$mode"
done < /proc/mounts
for d in ubi0_0 ubi0_1 ubi1_1 ubiblock0_1 ubiblock1_1; do
 if [ -c "/dev/$d" ]; then status=char
 elif [ -b "/dev/$d" ]; then status=block
 elif [ -e "/dev/$d" ]; then status=other
 else status=absent
 fi
 printf 'D|%s|%s\n' "$d" "$status"
done
printf 'END|1\n' '''

_DEVICE_NAMES = ('ubi0_0', 'ubi0_1', 'ubi1_1', 'ubiblock0_1', 'ubiblock1_1')
_ALLOWED_MODES = ('ro', 'rw', 'unknown')


@dataclass(frozen=True)
class LiveUbiReport:
    mounts: tuple[tuple[str, str, str, str], ...]
    devices: tuple[tuple[str, str], ...]

    def lines(self) -> list[str]:
        result = [
            'Xiaomi BE6500 RN02 / 1.0.64 — активные UBI: режимы монтирования и устройства',
            'ТОЛЬКО ЧТЕНИЕ: /proc/mounts и проверка типов /dev/ubi*.',
            'Не передаются исходные пути, произвольные источники и параметры монтирования.',
            'Файлы, тома UBI, NAND и NVRAM не открываются и не читаются.',
            '',
            'Известные монтирования текущей системы:',
        ]
        names = {'root': '/', 'data': '/data'}
        for target, fs, source, mode in self.mounts:
            result.append(f' {names[target]}: тип={fs}; источник={source}; режим={mode}')
        result += ['', 'Устройства логических томов UBI (проверка только типа):']
        descriptions = {'char': 'символьное', 'block': 'блочное',
                        'absent': 'не обнаружено', 'other': 'неожиданный тип'}
        for name, kind in self.devices:
            result.append(f' /dev/{name}: {descriptions[kind]}')
        root = next(m for m in self.mounts if m[0] == 'root')
        data = next(m for m in self.mounts if m[0] == 'data')
        result += ['', 'Предварительная оценка:']
        if root[1:] == ('squashfs', 'ubi0_1', 'ro'):
            result.append(' /: SquashFS смонтирована только для чтения; это не гарантирует неподвижность физического UBI-контейнера.')
        else:
            result.append(' /: ожидаемое монтирование SquashFS/ubi0_1/ro не подтверждено.')
        if data[1:] == ('ubifs', 'ubi1_1', 'rw'):
            result.append(' /data: UBIFS смонтирована с возможностью записи; согласованный NAND-снимок не гарантируется.')
        else:
            result.append(' /data: текущее монтирование не подтверждено как UBIFS/ubi1_1/rw; требуется отдельный анализ.')
        result += [
            '', 'Ограничения:',
            ' • Наличие /dev/ubi* НЕ доказывает возможность или безопасность его чтения.',
            ' • Режим ro файловой системы НЕ равен read-only режиму UBI-контейнера.',
            ' • Нельзя считать два одинаковых RAW NAND-дампа согласованным образом работающей UBIFS.',
            ' • Запрещены монтирование, remount, sync, freeze, attach/detach и переключение слотов.',
            ' • Резервирование mtd19/mtd23 этой версией не добавлено; никаких изменений роутера.',
        ]
        return result


def parse_live_ubi(raw: str, known_mounts) -> LiveUbiReport:
    if not isinstance(raw, str) or len(raw) > 2048 or '\x00' in raw:
        raise SafetyError('Повреждённые метаданные UBI.')
    lines = raw.splitlines()
    if not lines or lines[0] != 'START|1' or lines[-1] != 'END|1':
        raise SafetyError('Неполный отчёт активных UBI.')
    mounts: dict[str, tuple[str, str, str, str]] = {}
    devices: dict[str, str] = {}
    for line in lines[1:-1]:
        parts = line.split('|')
        if len(parts) == 5 and parts[0] == 'M':
            _, target, fs, source, mode = parts
            if (target not in ('root', 'data') or fs not in ('ubifs', 'squashfs', 'other') or
                source not in ('ubi0_1', 'ubi1_1', 'unknown') or mode not in _ALLOWED_MODES or
                target in mounts):
                raise SafetyError('Противоречивые режимы монтирования UBI.')
            mounts[target] = (target, fs, source, mode)
        elif len(parts) == 3 and parts[0] == 'D':
            _, name, kind = parts
            if name not in _DEVICE_NAMES or kind not in ('char', 'block', 'other', 'absent') or name in devices:
                raise SafetyError('Неожиданный тип устройства UBI.')
            if ((name.startswith('ubiblock') and kind == 'char') or
                (name.startswith('ubi') and not name.startswith('ubiblock') and kind == 'block')):
                raise SafetyError('Тип UBI-устройства противоречит ожидаемому.')
            devices[name] = kind
        else:
            raise SafetyError('Посторонние данные в отчёте активных UBI.')
    if set(mounts) != {'root', 'data'} or set(devices) != set(_DEVICE_NAMES):
        raise SafetyError('Не все точки монтирования или UBI-устройства проверены.')
    # Reject races with the existing preflight /proc/mounts snapshot.
    for target, fs, source, _ in mounts.values():
        if fs == 'other' or not any(t == target and f == fs and s == source
                                    for t, f, s in known_mounts.mounts):
            raise SafetyError('Точки монтирования изменились между проверками.')
    # Fail closed when another mount at a key point wasn't recognized.
    if sum(t in ('root', 'data') for t, _, _ in known_mounts.mounts) != 2:
        raise SafetyError('Дублирующиеся или неизвестные монтирования.')
    return LiveUbiReport(tuple(mounts[k] for k in ('root','data')),
                         tuple((k, devices[k]) for k in _DEVICE_NAMES))


def inspect_live_ubi(session, expected_topology: Topology) -> LiveUbiReport:
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала проверьте MTD/UBI.')
    known = inspect_mount_usage(session, expected_topology)
    rc, raw, stderr = session.run(LIVE_UBI_COMMAND, timeout=20, limit=4096)
    if rc != 0 or stderr:
        raise SafetyError('Не удалось безопасно проверить активные UBI.')
    return parse_live_ubi(raw, known)
