"""Strictly read-only NAND/UBI metadata preflight for physical RN02 / 1.0.64.

No flash contents, no SN, no passwords, no NVRAM, no destructive commands.
Only named kernel metadata files under /sys/class/mtd and /sys/class/ubi.
Unsupported attributes remain unknown; counters are NOT a certification of health.
"""
from __future__ import annotations
from dataclasses import dataclass
import re
from .core import SafetyError
from .topology import Topology, inspect_topology

# Explicit, bounded list of names. No user input appears in shell commands.
MTD_FIELDS = ('size', 'erasesize', 'writesize', 'oobsize', 'ecc_failures',
              'corrected_bits', 'bad_blocks', 'bbt_blocks',
              'ecc_strength', 'ecc_step_size', 'bitflip_threshold')
UBI_FIELDS = ('mtd_num', 'bad_peb_count', 'good_peb_count', 'max_ec',
              'mean_ec', 'min_io_size', 'leb_size', 'total_eraseblocks',
              'avail_eraseblocks', 'reserved_for_bad', 'ro_mode')
VOL_FIELDS = ('name', 'type', 'reserved_ebs', 'used_ebs', 'used_bytes',
              'usable_eb_size', 'data_bytes', 'corrupted', 'upd_marker')

# The only shell commands are POSIX read/test/printf/cat of fixed sysfs files.
# Deliberately no /dev/mtd*, no flash dump and no UBI attach/detach.
FLASH_HEALTH_COMMAND = r"""for n in 19 20 22 23; do
 for k in size erasesize writesize oobsize ecc_failures corrected_bits bad_blocks bbt_blocks ecc_strength ecc_step_size bitflip_threshold; do
  f="/sys/class/mtd/mtd$n/$k"
  [ -r "$f" ] || continue
  v=$(cat "$f" 2>/dev/null) || continue
  printf 'M|%s|%s|%s\n' "$n" "$k" "$v"
 done
done
# Exact numeric UBI device IDs and volumes below are filled from a fresh
# read-only topology snapshot (no hard-coded ubi0/ubi1 assumption).
for n in __UBI_IDS__; do
 for k in mtd_num bad_peb_count good_peb_count max_ec mean_ec min_io_size leb_size total_eraseblocks avail_eraseblocks reserved_for_bad ro_mode; do
  f="/sys/class/ubi/ubi$n/$k"
  [ -r "$f" ] || continue
  v=$(cat "$f" 2>/dev/null) || continue
  printf 'U|%s|%s|%s\n' "$n" "$k" "$v"
 done
done
for q in __VOLUME_IDS__; do
 u=${q%_*}; n=${q#*_}
 for k in name type reserved_ebs used_ebs used_bytes usable_eb_size data_bytes corrupted upd_marker; do
  f="/sys/class/ubi/ubi${u}_${n}/$k"
  [ -r "$f" ] || continue
  v=$(cat "$f" 2>/dev/null) || continue
  printf 'V|%s|%s|%s|%s\n' "$u" "$n" "$k" "$v"
 done
done"""


def flash_health_command(topology: Topology) -> str:
    """Include only numeric UBI IDs discovered in the same read-only scan.

    Different RN02 routers can attach the two UBI parents in a different
    order. The physical partition IDs and names remain tightly checked.
    """
    known = [(u, parent) for u, parent in topology.ubi_devices if parent in (19, 23)]
    if (len(known) > 2 or len({parent for _, parent in known}) != len(known) or
            len({u for u, _ in known}) != len(known) or
            any(not 0 <= u <= 31 for u, _ in known)):
        raise SafetyError('Привязки UBI неоднозначны. Для безопасности вывод ограничен; '
                          'это не доказательство повреждения NAND.')
    # One or both well-known UBI parents may be absent or attached under
    # unexpected names. Read verified MTD metadata nevertheless, explicitly
    # mark the result incomplete rather than fabricating a health verdict.
    ids = {u for u, _ in known}
    vols = [(u, n) for u, n, _ in topology.ubi_volumes if u in ids]
    if len(vols) > 32 or any(not (0 <= u <= 31 and 0 <= n <= 63) for u, n in vols):
        raise SafetyError('Список томов UBI слишком велик или неоднозначен; диагностика остановлена.')
    cmd = (FLASH_HEALTH_COMMAND
           .replace('__UBI_IDS__', ' '.join(str(u) for u in sorted(ids)))
           .replace('__VOLUME_IDS__', ' '.join(f'{u}_{n}' for u, n in sorted(vols))))
    if len(cmd.encode('ascii')) > 4500:
        raise SafetyError('Сценарий диагностики превысил безопасный размер.')
    return cmd

_MTD_TARGETS = (19, 20, 22, 23)
_SAFE_WORD = re.compile(r'[A-Za-z0-9_.:-]{1,64}\Z')
_NONNEGATIVE = re.compile(r'(0|[1-9][0-9]{0,19})\Z')


def _valid_value(field: str, value: str) -> bool:
    if field in ('name', 'type'):
        return bool(_SAFE_WORD.fullmatch(value))
    return bool(_NONNEGATIVE.fullmatch(value)) and int(value) <= 2**64 - 1


@dataclass(frozen=True)
class FlashHealthReport:
    topology: Topology
    mtd: tuple[tuple[int, str, str], ...]
    ubi: tuple[tuple[int, str, str], ...]
    volumes: tuple[tuple[int, int, str, str], ...]

    def assessment(self) -> tuple[str, str]:
        """Conservative interpretation of existing sysfs counters, no new IO.

        A healthy-looking UBI bad block or corrected ECC count is not by itself
        an error. Missing counters are NEVER treated as zero. This is not a full
        read/write NAND test and cannot certify hardware health.
        """
        mtd = {(n, k): int(v) for n, k, v in self.mtd if k in ('ecc_failures',)}
        ubi = {(n, k): int(v) for n, k, v in self.ubi if k == 'ro_mode'}
        vol = {(u, n, k): int(v) for u, n, k, v in self.volumes
               if k in ('corrupted', 'upd_marker')}
        if (any(v > 0 for v in mtd.values()) or
                any(v > 0 for v in ubi.values()) or
                any(v > 0 for v in vol.values())):
            return ('warning', 'Обнаружены признаки ошибок — требуется проверка')
        observed_parents = {parent for u, parent in self.topology.ubi_devices if
                            u in {idx for idx, key, _ in self.ubi if key == 'mtd_num'}}
        if (not mtd or not (ubi or any(k == 'corrupted' for _, _, k in vol)) or
                observed_parents != {19, 23} or
                any(parent not in (19, 23) for _, parent in self.topology.ubi_devices)):
            return ('unknown', 'Диагностика неполная: требуется уточнение UBI или счётчиков')
        return ('ok', 'По доступным показателям проблем не обнаружено')

    def lines(self) -> list[str]:
        result = [
            'Xiaomi BE6500 RN02 / MiWiFi 1.0.64 — NAND/UBI: подробная диагностика',
            'ТОЛЬКО ЧТЕНИЕ: /proc/mtd и метаданные /sys/class/mtd, /sys/class/ubi.',
            'Проверяются доступные служебные показатели NAND/UBI. Данные разделов и настройки роутера не изменяются.',
            '',
            'Заключение: ' + self.assessment()[1],
            'Оценка только по доступным счётчикам; это не полный тест исправности NAND.',
            '',
            'Оставшиеся физические MTD (н/д = атрибут отсутствует в ядре):',
        ]
        data = {(idx, k): v for idx, k, v in self.mtd}
        for idx in _MTD_TARGETS:
            part = next((p for p in self.topology.plan.partitions if p.number == idx), None)
            result.append(f' mtd{idx} — {part.name if part else "неизвестен"} '
                          f'({part.size if part else "?"} байт, тип={self.topology.type_for(idx) or "н/д"})')
            for key in MTD_FIELDS:
                result.append(f'    {key}: {data.get((idx, key), "н/д")}')
        result += ['', 'Контейнеры UBI (фактическая нумерация ядра):']
        expected_parents = {19, 23}
        active_parents = {parent for _, parent in self.topology.ubi_devices}
        if active_parents != expected_parents:
            result.append(' ВНИМАНИЕ: обнаружена неполная либо нестандартная привязка UBI; '
                          'интерпретация состояния ограничена.')
        udata = {(idx, k): v for idx, k, v in self.ubi}
        for ubi_num, parent in self.topology.ubi_devices:
            result.append(f' ubi{ubi_num} → mtd{parent if parent is not None else "?"}')
            for key in UBI_FIELDS:
                result.append(f'    {key}: {udata.get((ubi_num, key), "н/д")}')
        result += ['', 'Тома UBI (только метаданные):']
        vdata = {(u, n, k): v for u, n, k, v in self.volumes}
        volume_names = {(u, n): name for u, n, name in self.topology.ubi_volumes}
        for u, n, _ in self.topology.ubi_volumes:
            result.append(f' ubi{u}_{n}: {volume_names.get((u, n), "н/д")}')
            for key in VOL_FIELDS:
                result.append(f'    {key}: {vdata.get((u, n, key), "н/д")}')
        result += [
            '',
            'Справка:',
            ' • bad_blocks / bad_peb_count — показатели обнаруженных дефектных блоков; '
            'они не заменяют анализ ошибок чтения.',
            ' • ecc_failures / corrected_bits — счётчики ядра, а не проверка '
            'содержимого резервной копии.',
            ' • corrupted и upd_marker относятся к состоянию тома UBI; '
            'отсутствие атрибута не означает нулевое значение.',
            ' • Показатели могут изменяться во время работы. Нулевые значения '
            'не гарантируют отсутствие проблем NAND.',
            ' • Этот отчёт не позволяет по себе считать копии raw NAND '
            'пригодными для восстановления с OOB/ECC.',
            ' • Никаких операций записи, attach/detach UBI, изменения паролей '
            'или SSH эта проверка не выполняет.',
        ]
        return result


def parse_flash_health(raw: str, topology: Topology) -> FlashHealthReport:
    """Parse strict tagged metadata only; reject duplicates or unknown values."""
    if not raw or len(raw) > 24 * 1024 or '\x00' in raw:
        raise SafetyError('Неполные или чрезмерные данные sysfs: отчёт не построен.')
    mtd: dict[tuple[int, str], str] = {}
    ubi: dict[tuple[int, str], str] = {}
    ubi_targets = {u for u, parent in topology.ubi_devices if parent in (19, 23)}
    volume_targets = {(u, n) for u, n, _ in topology.ubi_volumes if u in ubi_targets}
    volumes: dict[tuple[int, int, str], str] = {}
    for line in raw.splitlines():
        fields = line.split('|')
        if len(fields) == 4 and fields[0] == 'M':
            _, idx, key, value = fields
            if not idx.isdecimal() or int(idx) not in _MTD_TARGETS or key not in MTD_FIELDS:
                raise SafetyError('Неожиданный раздел или параметр MTD в отчёте.')
            token = (int(idx), key)
            if token in mtd or not _valid_value(key, value):
                raise SafetyError('Повтор или некорректное значение MTD в sysfs.')
            mtd[token] = value
        elif len(fields) == 4 and fields[0] == 'U':
            _, idx, key, value = fields
            if not idx.isdecimal() or int(idx) not in ubi_targets or key not in UBI_FIELDS:
                raise SafetyError('Неожиданный контейнер или параметр UBI в отчёте.')
            token = (int(idx), key)
            if token in ubi or not _valid_value(key, value):
                raise SafetyError('Повтор или некорректное значение контейнера UBI.')
            ubi[token] = value
        elif len(fields) == 5 and fields[0] == 'V':
            _, u, n, key, value = fields
            if not u.isdecimal() or not n.isdecimal() or (int(u), int(n)) not in volume_targets or key not in VOL_FIELDS:
                raise SafetyError('Неожиданный том UBI или параметр в sysfs.')
            token = (int(u), int(n), key)
            if token in volumes or not _valid_value(key, value):
                raise SafetyError('Повтор или некорректное значение тома UBI.')
            volumes[token] = value
        else:
            raise SafetyError('Неожиданная строка в данных sysfs; отчёт не построен.')
    if not mtd and not ubi and not volumes:
        raise SafetyError('Ядро не предоставило запрошенных метаданных NAND/UBI.')
    for u, parent in topology.ubi_devices:
        observed = ubi.get((u, 'mtd_num'))
        if observed is not None and int(observed) != parent:
            raise SafetyError('Связь UBI → MTD изменилась во время диагностики.')
    for u, n, name in topology.ubi_volumes:
        observed = volumes.get((u, n, 'name'))
        if observed is not None and observed != name:
            raise SafetyError('Название тома UBI изменилось во время диагностики.')
    for idx in _MTD_TARGETS:
        part = next(p for p in topology.plan.partitions if p.number == idx)
        observed = mtd.get((idx, 'size'))
        if observed is not None and int(observed) != part.size:
            raise SafetyError('Размер MTD в sysfs не совпадает с /proc/mtd.')
    return FlashHealthReport(
        topology,
        tuple((idx, key, value) for (idx, key), value in sorted(mtd.items())),
        tuple((idx, key, value) for (idx, key), value in sorted(ubi.items())),
        tuple((u, n, key, value) for (u, n, key), value in sorted(volumes.items())),
    )


def inspect_flash_health(session, expected_topology: Topology) -> FlashHealthReport:
    """Re-verify root and complete topology BEFORE sysfs metadata read."""
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала выполните проверку структуры MTD/UBI.')
    fresh = inspect_topology(session, expected_topology.plan.layout_fingerprint)
    if (fresh.mtd_types != expected_topology.mtd_types or
            fresh.ubi_devices != expected_topology.ubi_devices or
            fresh.ubi_volumes != expected_topology.ubi_volumes):
        raise SafetyError('Структура MTD/UBI изменилась; диагностика остановлена.')
    if len(fresh.plan.partitions) != 27 or tuple(p.number for p in fresh.plan.partitions) != tuple(range(27)):
        raise SafetyError('Таблица разделов отличается от подтверждённой RN02.')
    for idx, expected_name in ((19, 'rootfs'), (20, 'rootfs_1'),
                               (22, 'crash'), (23, 'overlay')):
        part = fresh.plan.partitions[idx]
        if part.name != expected_name or fresh.type_for(idx) != 'nand':
            raise SafetyError(f'mtd{idx} не подтверждён как ожидаемый физический NAND.')
    # UBI numbers are dynamic kernel identifiers. Require the *physical*
    # backing partitions once each, but not specific ubi0/ubi1 ordering.
    command = flash_health_command(fresh)
    if any(fresh.type_for(idx) != 'ubi' for idx in (24, 25, 26)):
        raise SafetyError('Виртуальные MTD томов UBI не подтверждены.')
    rc, raw, _ = session.run(command, timeout=45, limit=32*1024)
    if rc != 0:
        raise SafetyError('Не удалось прочитать диагностические параметры sysfs.')
    return parse_flash_health(raw, fresh)
