"""Explicit read-only, fail-closed 42 MiB NAND dump of inactive RN02 mtd20.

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
import shutil
import threading
import time
from typing import Callable

from .core import SafetyError
from .backup import safe_backup_path
from .mount_usage import inspect_mount_usage
from .nand_capabilities import inspect_nand_capabilities
from .nand_page_probe import probe_mtd20_page, read_stats, PAGE_SIZE
from .topology import Topology

MTD20_SIZE = 42 * 1024 * 1024
# Same verified options as 0.1.31, but covering the entire partition.
# No device pathname or any user-provided content can reach this string.
MTD20_DUMP_COMMAND = (
    'nanddump --bb=padbad --omitoob --length=44040192 --quiet /dev/mtd20'
)
MAX_STDERR = 4096
IDLE_TIMEOUT = 90.0
TOTAL_TIMEOUT = 1200.0


def check_inactive(report) -> None:
    """Reject anything except the observed physical inactive mtd20."""
    t = report.tools.mounts.topology
    p = t.plan.partitions
    if (len(p) != 27 or tuple(q.number for q in p) != tuple(range(27)) or
            p[20].name != 'rootfs_1' or p[20].size != MTD20_SIZE or
            t.type_for(20) != 'nand' or
            t.ubi_devices != ((0, 19), (1, 23)) or
            t.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')) or
            any(t.type_for(n) != 'ubi' for n in (24, 25, 26))):
        raise SafetyError('Карта RN02/UBI отличается от проверенной, mtd20 не читаем.')
    if any(parent == 20 for _, parent in t.ubi_devices):
        raise SafetyError('mtd20 присоединён к UBI, резервирование запрещено.')
    if dict(report.tools.mounts.direct_mtd).get(20) or any(
            source == 'mtd20' for _, _, source in report.tools.mounts.mounts):
        raise SafetyError('mtd20 обнаружен в монтировании, резервирование запрещено.')
    if (report.help_status != 'available' or any(
            dict(report.options).get(k) != 'seen' for k in ('bb', 'omitoob', 'length')) or
            not dict(report.tools.tools).get('nanddump') or
            not dict(report.tools.devices).get('mtd20')):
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
        channel.exec_command(MTD20_DUMP_COMMAND)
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
                    if received > MTD20_SIZE:
                        raise SafetyError('nanddump прислал больше 42 МиБ; копирование остановлено.')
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
        if received != MTD20_SIZE:
            raise SafetyError(f'nanddump: получено {received} из {MTD20_SIZE} байт; копия отклонена.')
        if out is not None:
            out.flush()
            os.fsync(out.fileno())
        return digest.hexdigest()
    finally:
        if out is not None:
            out.close()
        channel.close()


@dataclass(frozen=True)
class MTD20Result:
    folder: Path
    checksum: str
    size: int = MTD20_SIZE


def backup_mtd20(session, expected_topology: Topology, base: Path, ip: str,
                 cancel: threading.Event, log: Callable[[str], None],
                 progress: Callable[[int, int], None]) -> MTD20Result:
    """Two independent NAND reads with strong preflight, no router writes."""
    if cancel.is_set():
        raise SafetyError('Копирование отменено до обращения к роутеру.')
    if not isinstance(expected_topology, Topology):
        raise SafetyError('Сначала проверьте карту MTD/UBI.')
    # Critical check before any NAND read, includes root UID and mounts.
    cap = inspect_nand_capabilities(session, expected_topology)
    check_inactive(cap)
    # Already-tested per-page operation also checks ECC counters and the
    # expected nanddump command behavior, without creating a file.
    probe_mtd20_page(session, expected_topology, cancel)
    before = read_stats(session)
    if before['bad_blocks'] != 0 or before['ecc_failures'] != 0:
        raise SafetyError('Обнаружены плохие блоки или ошибки ECC; резервирование остановлено.')

    base = Path(base)
    base.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(base).free < MTD20_SIZE + 128 * 1024 * 1024:
        raise SafetyError('Недостаточно места на диске: требуется 42 МиБ и запас 128 МиБ.')
    folder = safe_backup_path(base, ip)
    folder.mkdir(mode=0o700)
    partial = folder / 'mtd20.bin.partial'
    finished = folder / 'mtd20.bin'
    manifest_path = folder / 'manifest.json'
    manifest = {
        'tool': 'BE6500 Root SSH Manager', 'version': '0.1.32-beta',
        'model': 'RN02', 'firmware': '1.0.64', 'created': datetime.now().isoformat(),
        'partition': {'index': 20, 'name': 'rootfs_1', 'bytes': MTD20_SIZE},
        'format': 'nanddump-ecc-corrected-data-only', 'bad_block_mode': 'padbad',
        'oob_included': False, 'ecc_disabled': False,
        'not_raw_recovery_image': True, 'not_flashable_as_is': True,
        'complete': False, 'two_full_reads_match': False, 'sha256': None,
    }
    total = 2 * MTD20_SIZE
    log(f'Папка копии mtd20: {folder}')
    try:
        log('mtd20: первое чтение 42 МиБ через nanddump (в файл на ПК)…')
        first = stream_nanddump(session, cancel,
                                lambda n: progress(n, total), partial)
        checked_stats(before, read_stats(session))
        # Check that mtd20 did not become mounted/attached before second pass.
        mid = inspect_nand_capabilities(session, expected_topology)
        check_inactive(mid)
        log('mtd20: второе независимое чтение 42 МиБ (проверка SHA-256, без второго файла)…')
        second = stream_nanddump(session, cancel,
                                 lambda n: progress(MTD20_SIZE + n, total))
        checked_stats(before, read_stats(session))
        # Same root/partition/mount checks after both reads.
        final = inspect_nand_capabilities(session, expected_topology)
        check_inactive(final)
        if first != second:
            raise SafetyError('SHA-256 двух независимых чтений mtd20 не совпали; копия отклонена.')
        if cancel.is_set():
            raise SafetyError('Операция отменена до подтверждения копии.')
        # Ensure bytes on disk still match the stream hash before commit.
        local_hash = hashlib.sha256()
        local_bytes = 0
        with partial.open('rb') as f:
            while block := f.read(1024 * 1024):
                local_bytes += len(block)
                local_hash.update(block)
        if local_bytes != MTD20_SIZE or local_hash.hexdigest() != first:
            raise SafetyError('Проверка сохранённого файла на ПК не совпала с полученными данными.')
        # Only a verified file gets a final .bin name.
        partial.replace(finished)
        manifest.update(complete=True, two_full_reads_match=True, sha256=first)
        progress(total, total)
        log('mtd20: сохранён, 42 МиБ; два полных чтения и SHA-256 совпали; ECC без новых ошибок.')
        log('ВАЖНО: ECC-corrected data-only NAND dump, без OOB. Не готовый образ для прошивки!')
        return MTD20Result(folder, first)
    finally:
        partial.unlink(missing_ok=True)
        # If a file or manifest update failed, success must never be inferred
        # solely from presence of an .bin file.
        try:
            manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
            if os.name == 'posix':
                os.chmod(manifest_path, 0o600)
        except OSError:
            # A failed manifest write is never hidden behind a successful return.
            raise SafetyError('Не удалось записать manifest.json: результат резервирования не подтверждён.')
