"""Read-only, fail-closed 0.5 MiB data-only NAND dump of unmounted RN02 mtd22 (crash).

Uses nanddump (ECC enabled, OOB omitted, bad block positions padded) twice:
one pass streamed into a partial file on the PC, one independent pass hashed
without a second file. Every received byte is bounded and checked. No router
filesystem writes, MTD writes, UBI operations, boot changes or reboots.

The output is an ECC-corrected *data-only logical dump*, NOT a directly
flashable physical NAND image and NOT a validated restoration procedure.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import threading
import time
from typing import Callable

from .core import SafetyError
from .backup import safe_backup_path
from .nand_capabilities import inspect_nand_capabilities
from .topology import Topology

MTD22_SIZE = 512 * 1024
# Same verified options as 0.1.31, but covering the entire partition.
# No device pathname or any user-provided content can reach this string.
MTD22_DUMP_COMMAND = (
    'nanddump --bb=padbad --omitoob --length=524288 --quiet /dev/mtd22'
)
MAX_STDERR = 4096
IDLE_TIMEOUT = 90.0
TOTAL_TIMEOUT = 180.0
STATS_FIELDS = ('size','erasesize','writesize','oobsize','bad_blocks','ecc_failures','corrected_bits')
MTD22_STATS_COMMAND = r"""if [ ! -c /dev/mtd22 ]; then exit 1; fi
printf 'START|1\n'
for key in size erasesize writesize oobsize bad_blocks ecc_failures corrected_bits; do
 if [ ! -r /sys/class/mtd/mtd22/$key ]; then exit 2; fi
 value=$(cat /sys/class/mtd/mtd22/$key 2>/dev/null) || exit 3
 printf 'F|%s|%s\n' "$key" "$value"
done
printf 'END|1\n' """


def parse_mtd22_stats(raw: str) -> dict[str, int]:
    if not isinstance(raw, str) or len(raw) > 600 or '\x00' in raw:
        raise SafetyError('Некорректные атрибуты mtd22.')
    lines = raw.splitlines()
    if len(lines) != len(STATS_FIELDS) + 2 or lines[0] != 'START|1' or lines[-1] != 'END|1':
        raise SafetyError('Атрибуты mtd22 получены не полностью.')
    result = {}
    for key, line in zip(STATS_FIELDS, lines[1:-1]):
        fields = line.split('|')
        if len(fields) != 3 or fields[:2] != ['F', key] or not re.fullmatch(r'(0|[1-9][0-9]{0,11})', fields[2]):
            raise SafetyError('Невозможно проверить NAND-геометрию или счётчики ошибок mtd22.')
        result[key] = int(fields[2])
    if (result['size'] != MTD22_SIZE or result['erasesize'] != 131072 or
            result['writesize'] != 2048 or result['oobsize'] != 64 or
            result['bad_blocks'] != 0 or result['ecc_failures'] != 0):
        raise SafetyError('Геометрия mtd22 изменилась или обнаружены ошибки NAND.')
    return result


def read_stats(session) -> dict[str, int]:
    rc, out, err = session.run(MTD22_STATS_COMMAND, timeout=15, limit=800)
    if rc != 0 or err.strip():
        raise SafetyError('Не удалось проверить параметры mtd22 перед чтением.')
    return parse_mtd22_stats(out)


def check_unmounted(report) -> None:
    """Reject anything except the witnessed physical, unmounted crash MTD."""
    t = report.tools.mounts.topology
    p = t.plan.partitions
    if (len(p) != 27 or tuple(q.number for q in p) != tuple(range(27)) or
            p[22].name != 'crash' or p[22].size != MTD22_SIZE or
            t.type_for(22) != 'nand' or
            p[19].name != 'rootfs' or p[20].name != 'rootfs_1' or
            p[23].name != 'overlay' or
            t.ubi_devices != ((0, 19), (1, 23)) or
            t.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')) or
            any(t.type_for(n) != 'ubi' for n in (24, 25, 26))):
        raise SafetyError('Карта RN02/UBI отличается от проверенной, mtd22 не читаем.')
    if any(parent == 22 for _, parent in t.ubi_devices):
        raise SafetyError('mtd22 присоединён к UBI, резервирование запрещено.')
    if dict(report.tools.mounts.direct_mtd).get(22) or any(
            source in ('mtd22', 'mtdblock22', '/dev/mtd22', '/dev/mtdblock22')
            for _, _, source in report.tools.mounts.mounts):
        raise SafetyError('mtd22 обнаружен в монтировании, чтение запрещено.')
    if (report.help_status != 'available' or any(
            dict(report.options).get(k) != 'seen' for k in ('bb', 'omitoob', 'length')) or
            not dict(report.tools.tools).get('nanddump')):
        raise SafetyError('nanddump, устройство или требуемые параметры не подтверждены.')


def checked_stats(old: dict[str, int], new: dict[str, int]) -> None:
    if new != old:
        raise SafetyError('Счётчики ECC, плохих блоков или геометрия NAND изменились: копия не подтверждена.')


def stream_nanddump(session, cancel: threading.Event,
                    on_bytes: Callable[[int], None], path: Path | None = None) -> str:
    """Stream an entire nanddump to a local file or hash-only, with strict bounds.

    Never emit binary bytes to logs. Path=None is the independent verification
    pass and creates no file. Nonzero exit, stderr, short/long stream all fail.
    """
    transport = getattr(session, 'transport', None)
    if transport is None or not transport.is_authenticated():
        raise SafetyError('SSH root не подтверждён.')
    if cancel.is_set():
        raise SafetyError('Копирование отменено до открытия NAND.')
    channel = transport.open_session(timeout=10)
    digest = hashlib.sha256()
    received = 0
    stderr = bytearray()
    started = last = time.monotonic()
    out = None
    try:
        if path is not None:
            out = open(path, 'xb')
        channel.exec_command(MTD22_DUMP_COMMAND)
        while True:
            if cancel.is_set():
                raise SafetyError('Пользователь отменил чтение NAND.')
            now = time.monotonic()
            if now - started > TOTAL_TIMEOUT or now - last > IDLE_TIMEOUT:
                raise SafetyError('Тайм-аут nanddump; неполная копия отклонена.')
            moved = False
            if channel.recv_ready():
                block = channel.recv(65536)
                if block:
                    received += len(block)
                    if received > MTD22_SIZE:
                        raise SafetyError('nanddump прислал больше 0,5 МиБ; копирование остановлено.')
                    digest.update(block)
                    if out is not None:
                        out.write(block)
                    on_bytes(received)
                    moved = True
            if channel.recv_stderr_ready():
                block = channel.recv_stderr(4096)
                if block:
                    stderr.extend(block)
                    if len(stderr) > MAX_STDERR:
                        raise SafetyError('Избыточный вывод ошибок nanddump; копирование остановлено.')
                    moved = True
            if moved:
                last = time.monotonic()
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                rc = channel.recv_exit_status()
                if rc != 0 or stderr:
                    raise SafetyError('nanddump сообщил об ошибке или предупреждении; копия отклонена.')
                break
            if not moved:
                time.sleep(0.03)
        if received != MTD22_SIZE:
            raise SafetyError(f'nanddump: получено {received} из {MTD22_SIZE} байт; копия отклонена.')
        if out is not None:
            out.flush()
            os.fsync(out.fileno())
        return digest.hexdigest()
    finally:
        if out is not None:
            out.close()
        channel.close()


@dataclass(frozen=True)
class MTD22Result:
    folder: Path
    checksum: str
    size: int = MTD22_SIZE


def backup_mtd22(session, expected_topology: Topology, base: Path, ip: str,
                 cancel: threading.Event, log: Callable[[str], None],
                 progress: Callable[[int, int], None]) -> MTD22Result:
    """Two independent NAND reads with strong preflight, no router writes."""
    if cancel.is_set():
        raise SafetyError('Копирование отменено до обращения к роутеру.')
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала проверьте карту MTD/UBI.')
    # Critical check before any NAND read, includes root UID and mounts.
    cap = inspect_nand_capabilities(session, expected_topology)
    check_unmounted(cap)
    before = read_stats(session)
    if before['bad_blocks'] != 0 or before['ecc_failures'] != 0:
        raise SafetyError('Обнаружены плохие блоки или ошибки ECC; резервирование остановлено.')

    base = Path(base)
    base.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(base).free < MTD22_SIZE + 32 * 1024 * 1024:
        raise SafetyError('Недостаточно места на диске: требуется 0,5 МиБ и запас 32 МиБ.')
    folder = safe_backup_path(base, ip)
    folder.mkdir(mode=0o700)
    partial = folder / 'mtd22.bin.partial'
    finished = folder / 'mtd22.bin'
    manifest_path = folder / 'manifest.json'
    manifest = {
        'tool': 'BE6500 Root SSH Manager', 'version': '0.1.33-beta',
        'model': 'RN02', 'firmware': '1.0.64', 'created': datetime.now().isoformat(),
        'partition': {'index': 22, 'name': 'crash', 'bytes': MTD22_SIZE},
        'format': 'nanddump-ecc-corrected-data-only', 'bad_block_mode': 'padbad',
        'oob_included': False, 'ecc_disabled': False,
        'not_raw_recovery_image': True, 'not_flashable_as_is': True,
        'complete': False, 'two_full_reads_match': False, 'sha256': None,
    }
    total = 2 * MTD22_SIZE
    log(f'Папка копии mtd22: {folder}')
    committed = False
    try:
        log('mtd22: первое чтение 0,5 МиБ через nanddump (в файл на ПК)…')
        first = stream_nanddump(session, cancel,
                                lambda n: progress(n, total), partial)
        checked_stats(before, read_stats(session))
        # Check that mtd22 did not become mounted/attached before second pass.
        mid = inspect_nand_capabilities(session, expected_topology)
        check_unmounted(mid)
        log('mtd22: второе независимое чтение 0,5 МиБ (проверка SHA-256, без второго файла)…')
        second = stream_nanddump(session, cancel,
                                 lambda n: progress(MTD22_SIZE + n, total))
        checked_stats(before, read_stats(session))
        # Same root/partition/mount checks after both reads.
        final = inspect_nand_capabilities(session, expected_topology)
        check_unmounted(final)
        if first != second:
            raise SafetyError('SHA-256 двух независимых чтений mtd22 не совпали; копия отклонена.')
        if cancel.is_set():
            raise SafetyError('Операция отменена до подтверждения копии.')
        # Ensure bytes on disk still match the stream hash before commit.
        local_hash = hashlib.sha256()
        local_bytes = 0
        with partial.open('rb') as f:
            while block := f.read(1024 * 1024):
                local_bytes += len(block)
                local_hash.update(block)
        if local_bytes != MTD22_SIZE or local_hash.hexdigest() != first:
            raise SafetyError('Проверка сохранённого файла на ПК не совпала с полученными данными.')
        # Commit the data and manifest together as far as ordinary files permit.
        # On any failure before manifest persistence, remove the final .bin.
        partial.replace(finished)
        manifest.update(complete=True, two_full_reads_match=True, sha256=first)
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
        if os.name == 'posix':
            os.chmod(manifest_path, 0o600)
        committed = True
        progress(total, total)
        log('mtd22: сохранён, 0,5 МиБ; два полных чтения и SHA-256 совпали; ECC без новых ошибок.')
        log('ВАЖНО: ECC-corrected data-only NAND dump, без OOB. Не готовый образ для прошивки!')
        return MTD22Result(folder, first)
    finally:
        partial.unlink(missing_ok=True)
        if not committed:
            finished.unlink(missing_ok=True)
            manifest.update(complete=False, two_full_reads_match=False, sha256=None)
            try:
                manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
                if os.name == 'posix':
                    os.chmod(manifest_path, 0o600)
            except OSError:
                raise SafetyError('Не удалось записать manifest.json: результат резервирования не подтверждён.')
