"""Read-only MTD/UBI sysfs topology diagnostics for RN02 / 1.0.64.

This module never reads flash contents, SN, /etc/shadow, NVRAM or filesystem
files; only public kernel metadata under /sys/class/{mtd,ubi}. No probes that
attach/detach volumes and no guessed mapping between similarly named devices.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from .backup import BackupPlan, inspect_backup
from .core import SafetyError

# No data supplied by the user is interpolated into this command. These are
# *read-only* sysfs attributes; BusyBox ash supports the POSIX shell features.
TOPOLOGY_COMMAND = r'''for f in /sys/class/mtd/mtd[0-9]*/type; do
  [ -r "$f" ] || continue
  d=${f%/type}; d=${d##*/}
  v=$(cat "$f" 2>/dev/null) || continue
  printf 'MTD|%s|%s\n' "$d" "$v"
done
for f in /sys/class/ubi/ubi[0-9]*/mtd_num; do
  [ -r "$f" ] || continue
  d=${f%/mtd_num}; d=${d##*/}
  v=$(cat "$f" 2>/dev/null) || continue
  printf 'UBI|%s|%s\n' "$d" "$v"
done
for f in /sys/class/ubi/ubi[0-9]*_[0-9]*/name; do
  [ -r "$f" ] || continue
  d=${f%/name}; d=${d##*/}
  v=$(cat "$f" 2>/dev/null) || continue
  printf 'VOL|%s|%s\n' "$d" "$v"
done'''

MTD_LINE = re.compile(r'^MTD\|mtd([0-9]{1,3})\|([a-zA-Z0-9_-]{1,24})$')
UBI_LINE = re.compile(r'^UBI\|ubi([0-9]{1,3})\|([0-9]{1,3})$')
VOL_LINE = re.compile(r'^VOL\|ubi([0-9]{1,3})_([0-9]{1,3})\|([A-Za-z0-9_.:-]{1,64})$')
PHYSICAL_TYPES = {'nand', 'nor', 'rom', 'slc-nand', 'mlc-nand'}

@dataclass(frozen=True)
class Topology:
    plan: BackupPlan
    mtd_types: tuple[tuple[int, str], ...]
    ubi_devices: tuple[tuple[int, int], ...]
    ubi_volumes: tuple[tuple[int, int, str], ...]

    def type_for(self, index: int) -> str | None:
        return dict(self.mtd_types).get(index)

    def select_mibib(self):
        """Allow only RN02's exact 1 MiB MIBIB on physical NAND.

        A name alone is insufficient. Require recorded sysfs type and exact
        UBI attachments for the device examined by the user. Never select a
        virtual UBI-backed MTD or an unexpected partition index/size.
        """
        self.plan.selected('critical')  # ART and bdata still must be unambiguous
        matches = [p for p in self.plan.partitions
                   if p.name.casefold() in ('mibib', '0:mibib')]
        matches = [p for p in matches
                   if p.number == 2 and p.name == '0:MIBIB'
                   and p.size == 1024 * 1024]
        if sum(1 for p in self.plan.partitions
               if p.name.casefold() in ('mibib', '0:mibib')) != 1:
            raise SafetyError('Найдены неоднозначные имена MIBIB в /proc/mtd. Копирование запрещено.')
        if len(matches) != 1:
            raise SafetyError('MIBIB не найден в ожидаемом месте mtd2 (0:MIBIB, 1 МиБ). Копирование остановлено.')
        if self.type_for(2) != 'nand':
            raise SafetyError('Тип mtd2 не подтверждён как физический NAND. Копирование запрещено.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Карта привязки UBI отличается от проверенной RN02. Копирование запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Не удалось подтвердить виртуальные MTD UBI. Копирование запрещено.')
        if any(parent == 2 for _, parent in self.ubi_devices):
            raise SafetyError('mtd2 используется контейнером UBI. Копирование запрещено.')
        return matches[0]

    def select_sbl1_pair(self):
        """Select the two exact, hardware-observed 1 MiB SBL1 NAND partitions.

        This is a narrowly approved read-only *logical* export, not a NAND
        restoration procedure. Fail closed if the topology is not the RN02
        layout observed by its owner on 2026-11-18.
        """
        self.plan.selected('critical')  # ART and bdata must remain unique.
        parts = self.plan.partitions
        expected = ((0, '0:SBL1', 1024 * 1024),
                    (1, '0:SBL1_1', 1024 * 1024))
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        selected = []
        for index, name, size in expected:
            matches = [p for p in parts if p.number == index and p.name == name and p.size == size]
            if len(matches) != 1 or self.type_for(index) != 'nand':
                raise SafetyError(f'mtd{index}: SBL1 не подтверждён по имени, размеру или типу NAND.')
            selected.append(matches[0])
        if sum(p.name.casefold() in ('sbl1', '0:sbl1') for p in parts) != 1 or \
           sum(p.name.casefold() in ('sbl1_1', '0:sbl1_1') for p in parts) != 1:
            raise SafetyError('Обнаружены неоднозначные имена SBL1; копирование запрещено.')
        anchors = ((2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        # The sysfs type and name of overlay are checked; its rounded UI
        # size is NOT treated as an exact-byte hardware specification.
        for number, name, size, kind in anchors:
            part = parts[number]
            if part.name != name or (size is not None and part.size != size) or self.type_for(number) != kind:
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязка UBI изменилась; копирование SBL1 запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (0, 1) for _, parent in self.ubi_devices):
            raise SafetyError('SBL1 неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_bootconfig_pair(self):
        """Allow only the observed 512 KiB physical NAND BOOTCONFIG pair.

        No write, no UBI export, no assumption that these logical dumps can be
        restored to raw NAND. Stop for any ambiguity in the owner-observed map.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        expected = ((3, '0:BOOTCONFIG', 512 * 1024),
                    (4, '0:BOOTCONFIG1', 512 * 1024))
        selected = []
        for number, name, size in expected:
            matched = [p for p in parts
                       if p.number == number and p.name == name and p.size == size]
            if len(matched) != 1 or self.type_for(number) != 'nand':
                raise SafetyError(f'mtd{number}: BOOTCONFIG не подтверждён по имени, размеру или типу NAND.')
            selected.append(matched[0])
            if sum(p.name.casefold() == name.casefold() for p in parts) != 1:
                raise SafetyError(f'Имя {name} неоднозначно в карте MTD.')
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if part.name != name or (size is not None and part.size != size) or self.type_for(number) != kind:
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование BOOTCONFIG запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (3, 4) for _, parent in self.ubi_devices):
            raise SafetyError('BOOTCONFIG неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_qsee_pair(self):
        """Select only RN02's observed two 2-MiB physical NAND QSEE entries.

        Read-only logical data export, not a raw NAND or firmware restoration
        procedure. Whitelist exact identities and require the witnessed UBI
        topology; refuse any unexpected geometry or ambiguous partition names.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        expected = ((5, '0:QSEE', 2 * 1024 * 1024),
                    (6, '0:QSEE_1', 2 * 1024 * 1024))
        selected = []
        for index, name, size in expected:
            part = parts[index]
            if (part.number != index or part.name != name or part.size != size
                    or self.type_for(index) != 'nand'):
                raise SafetyError(f'mtd{index}: QSEE не подтверждён по имени, размеру или типу NAND.')
            if sum(p.name.casefold() == name.casefold() for p in parts) != 1:
                raise SafetyError(f'Имя {name} неоднозначно в карте MTD.')
            selected.append(part)
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование QSEE запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование QSEE запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (5, 6) for _, parent in self.ubi_devices):
            raise SafetyError('QSEE неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_devcfg_pair(self):
        """Allow ONLY the witnessed mtd7/mtd8 physical NAND DEVCFG pair.

        The operation reads logical /dev/mtdblock data; it is not a raw-NAND
        recovery procedure. Reject differences from the observed RN02/1.0.64
        inventory or its parent/child UBI topology.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        expected = ((7, '0:DEVCFG', 512 * 1024),
                    (8, '0:DEVCFG_1', 512 * 1024))
        selected = []
        for number, name, size in expected:
            part = parts[number]
            if (part.number != number or part.name != name or part.size != size
                    or self.type_for(number) != 'nand'):
                raise SafetyError(f'mtd{number}: DEVCFG не подтверждён по имени, размеру или типу NAND.')
            if sum(p.name.casefold() == name.casefold() for p in parts) != 1:
                raise SafetyError(f'Имя {name} неоднозначно в карте MTD.')
            selected.append(part)
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование DEVCFG запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование DEVCFG запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (7, 8) for _, parent in self.ubi_devices):
            raise SafetyError('DEVCFG неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_tme_pair(self):
        """Allow ONLY the observed mtd9/mtd10 physical NAND TME pair.

        These are read-only logical MTD exports; never assume raw NAND recovery
        or extrapolate this map to other router models or firmware versions.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        expected = ((9, '0:TME', 512 * 1024),
                    (10, '0:TME_1', 512 * 1024))
        selected = []
        for number, name, size in expected:
            part = parts[number]
            if (part.number != number or part.name != name or part.size != size
                    or self.type_for(number) != 'nand'):
                raise SafetyError(f'mtd{number}: TME не подтверждён по имени, размеру или типу NAND.')
            if sum(p.name.casefold() == name.casefold() for p in parts) != 1:
                raise SafetyError(f'Имя {name} неоднозначно в карте MTD.')
            selected.append(part)
        # Already verified device landmarks, including the preceding DEVCFG pair.
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (7, '0:DEVCFG', 512 * 1024, 'nand'),
                   (8, '0:DEVCFG_1', 512 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование TME запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование TME запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (9, 10) for _, parent in self.ubi_devices):
            raise SafetyError('TME неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_cdt_pair(self):
        """Read-only: ONLY exact RN02 mtd11/mtd12 physical NAND CDT pair.

        This does NOT produce raw NAND restoration images. Fail closed unless
        the full observed RN02/1.0.64 MTD identity and UBI metadata match.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        expected = ((11, '0:CDT', 512 * 1024),
                    (12, '0:CDT_1', 512 * 1024))
        selected = []
        for number, name, size in expected:
            part = parts[number]
            if (part.number != number or part.name != name or part.size != size
                    or self.type_for(number) != 'nand'):
                raise SafetyError(f'mtd{number}: CDT не подтверждён по имени, размеру или типу NAND.')
            if sum(p.name.casefold() == name.casefold() for p in parts) != 1:
                raise SafetyError(f'Имя {name} неоднозначно в карте MTD.')
            selected.append(part)
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (7, '0:DEVCFG', 512 * 1024, 'nand'),
                   (8, '0:DEVCFG_1', 512 * 1024, 'nand'),
                   (9, '0:TME', 512 * 1024, 'nand'),
                   (10, '0:TME_1', 512 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование CDT запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование CDT запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (11, 12) for _, parent in self.ubi_devices):
            raise SafetyError('CDT неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_appsblenv(self):
        """Select ONLY the owner-observed mtd13 512 KiB NAND APPSBLENV.

        This is a read-only logical export, not a raw NAND recovery image.
        Fail closed unless every expected identity and UBI attachment matches.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        target = parts[13]
        if (target.number != 13 or target.name != '0:APPSBLENV'
                or target.size != 512 * 1024 or self.type_for(13) != 'nand'):
            raise SafetyError('mtd13: APPSBLENV не подтверждён по имени, размеру или типу NAND.')
        if sum(p.name.casefold() == '0:appsblenv' for p in parts) != 1:
            raise SafetyError('Имя APPSBLENV неоднозначно в карте MTD.')
        # Independent anchors match the hardware inventory previously observed.
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (7, '0:DEVCFG', 512 * 1024, 'nand'),
                   (8, '0:DEVCFG_1', 512 * 1024, 'nand'),
                   (9, '0:TME', 512 * 1024, 'nand'),
                   (10, '0:TME_1', 512 * 1024, 'nand'),
                   (11, '0:CDT', 512 * 1024, 'nand'),
                   (12, '0:CDT_1', 512 * 1024, 'nand'),
                   (14, '0:APPSBL', 1024 * 1024, 'nand'),
                   (15, '0:APPSBL_1', 1024 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование APPSBLENV запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование APPSBLENV запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent == 13 for _, parent in self.ubi_devices):
            raise SafetyError('APPSBLENV неожиданно используется контейнером UBI.')
        return target

    def select_appsbl_pair(self):
        """Only owner-verified mtd14 and mtd15 physical NAND, read-only.

        Reject unexpected maps/types/UBI devices, before opening mtdblock.
        These logical reads do not capture NAND OOB/ECC.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        expected = ((14, '0:APPSBL', 1024 * 1024),
                    (15, '0:APPSBL_1', 1024 * 1024))
        selected = []
        for number, name, size in expected:
            part = parts[number]
            if (part.number != number or part.name != name or part.size != size
                    or self.type_for(number) != 'nand'):
                raise SafetyError(f'mtd{number}: APPSBL не подтверждён по имени, размеру или типу NAND.')
            if sum(p.name.casefold() == name.casefold() for p in parts) != 1:
                raise SafetyError(f'Имя {name} неоднозначно в карте MTD.')
            selected.append(part)
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (7, '0:DEVCFG', 512 * 1024, 'nand'),
                   (8, '0:DEVCFG_1', 512 * 1024, 'nand'),
                   (9, '0:TME', 512 * 1024, 'nand'),
                   (10, '0:TME_1', 512 * 1024, 'nand'),
                   (11, '0:CDT', 512 * 1024, 'nand'),
                   (12, '0:CDT_1', 512 * 1024, 'nand'),
                   (13, '0:APPSBLENV', 512 * 1024, 'nand'),
                   (16, '0:TRAINING', 512 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (18, '0:LICENSE', 256 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (22, 'crash', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование APPSBL запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование APPSBL запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent in (14, 15) for _, parent in self.ubi_devices):
            raise SafetyError('APPSBL неожиданно используется контейнером UBI.')
        return tuple(selected)

    def select_training(self):
        """Select only observed mtd16 (0:TRAINING, 512 KiB) on physical NAND.

        Read-only logical /dev/mtdblock16 copy; NOT raw NAND/OOB/ECC backup.
        Never infer identity from the name alone or accept changed MTD/UBI maps.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        target = parts[16]
        if (target.number != 16 or target.name != '0:TRAINING' or
                target.size != 512 * 1024 or self.type_for(16) != 'nand'):
            raise SafetyError('mtd16: TRAINING не подтверждён по имени, размеру или типу NAND.')
        if sum(p.name.casefold() == '0:training' for p in parts) != 1:
            raise SafetyError('Имя TRAINING неоднозначно в карте MTD.')
        # Exact independent landmarks from the owner's verified MTD inventory.
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (7, '0:DEVCFG', 512 * 1024, 'nand'),
                   (8, '0:DEVCFG_1', 512 * 1024, 'nand'),
                   (9, '0:TME', 512 * 1024, 'nand'),
                   (10, '0:TME_1', 512 * 1024, 'nand'),
                   (11, '0:CDT', 512 * 1024, 'nand'),
                   (12, '0:CDT_1', 512 * 1024, 'nand'),
                   (13, '0:APPSBLENV', 512 * 1024, 'nand'),
                   (14, '0:APPSBL', 1024 * 1024, 'nand'),
                   (15, '0:APPSBL_1', 1024 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (18, '0:LICENSE', 256 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (22, 'crash', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование TRAINING запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование TRAINING запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent == 16 for _, parent in self.ubi_devices):
            raise SafetyError('TRAINING неожиданно используется контейнером UBI.')
        return target

    def select_license(self):
        """Select ONLY physical NAND mtd18 (0:LICENSE), 256 KiB.

        Read-only logical MTD export; NOT a raw NAND dump with OOB/ECC.
        Unknown or changed device layout, MTD type or UBI map is fatal.
        """
        self.plan.selected('critical')
        parts = self.plan.partitions
        if len(parts) != 27 or tuple(p.number for p in parts) != tuple(range(27)):
            raise SafetyError('Карта RN02 отличается от проверенной (ожидалось 27 разделов).')
        target = parts[18]
        if (target.number != 18 or target.name != '0:LICENSE' or
                target.size != 256 * 1024 or self.type_for(18) != 'nand'):
            raise SafetyError('mtd18: LICENSE не подтверждён по имени, размеру или типу NAND.')
        if sum(p.name.casefold() == '0:license' for p in parts) != 1:
            raise SafetyError('Имя LICENSE неоднозначно в карте MTD.')
        # Anchors observed in the same device's /proc/mtd and sysfs report.
        anchors = ((0, '0:SBL1', 1024 * 1024, 'nand'),
                   (1, '0:SBL1_1', 1024 * 1024, 'nand'),
                   (2, '0:MIBIB', 1024 * 1024, 'nand'),
                   (3, '0:BOOTCONFIG', 512 * 1024, 'nand'),
                   (4, '0:BOOTCONFIG1', 512 * 1024, 'nand'),
                   (5, '0:QSEE', 2 * 1024 * 1024, 'nand'),
                   (6, '0:QSEE_1', 2 * 1024 * 1024, 'nand'),
                   (7, '0:DEVCFG', 512 * 1024, 'nand'),
                   (8, '0:DEVCFG_1', 512 * 1024, 'nand'),
                   (9, '0:TME', 512 * 1024, 'nand'),
                   (10, '0:TME_1', 512 * 1024, 'nand'),
                   (11, '0:CDT', 512 * 1024, 'nand'),
                   (12, '0:CDT_1', 512 * 1024, 'nand'),
                   (13, '0:APPSBLENV', 512 * 1024, 'nand'),
                   (14, '0:APPSBL', 1024 * 1024, 'nand'),
                   (15, '0:APPSBL_1', 1024 * 1024, 'nand'),
                   (16, '0:TRAINING', 512 * 1024, 'nand'),
                   (17, '0:ART', 2 * 1024 * 1024, 'nand'),
                   (19, 'rootfs', 42 * 1024 * 1024, 'nand'),
                   (20, 'rootfs_1', 42 * 1024 * 1024, 'nand'),
                   (21, 'bdata', 512 * 1024, 'nand'),
                   (22, 'crash', 512 * 1024, 'nand'),
                   (23, 'overlay', None, 'nand'))
        for number, name, size, kind in anchors:
            part = parts[number]
            if (part.number != number or part.name != name or
                    (size is not None and part.size != size) or self.type_for(number) != kind):
                raise SafetyError('Контрольные разделы RN02 отличаются от подтверждённой карты.')
        if self.ubi_devices != ((0, 19), (1, 23)):
            raise SafetyError('Привязки UBI изменились; копирование LICENSE запрещено.')
        if self.ubi_volumes != ((0, 0, 'kernel'), (0, 1, 'ubi_rootfs'), (1, 1, 'cfg')):
            raise SafetyError('Список томов UBI изменился; копирование LICENSE запрещено.')
        if any(self.type_for(n) != 'ubi' for n in (24, 25, 26)):
            raise SafetyError('Виртуальные MTD UBI не подтверждены.')
        if any(parent == 18 for _, parent in self.ubi_devices):
            raise SafetyError('LICENSE неожиданно используется контейнером UBI.')
        return target

    def classification(self, index: int) -> str:
        kind = self.type_for(index)
        if kind == 'ubi':
            return 'виртуальный MTD (UBI)'
        if kind in PHYSICAL_TYPES:
            return 'MTD на флеш-памяти'
        return 'тип не подтверждён'

    def lines(self) -> list[str]:
        result = [
            'BE6500 RN02 / 1.0.64 — проверка структуры MTD/UBI',
            'ТОЛЬКО ЧТЕНИЕ: /proc/mtd и /sys/class/mtd, /sys/class/ubi.',
            'Никакие разделы, пароли, SN или системные настройки не читались и не изменялись.',
            '',
            'MTD-разделы (тип предоставлен ядром Linux):',
        ]
        for part in self.plan.partitions:
            kind = self.type_for(part.number) or 'недоступен'
            result.append(f' mtd{part.number:<3} {part.name:<18} тип={kind:<12} {self.classification(part.number)}')
        result.append('')
        result.append('UBI-контейнеры (прямая связь по sysfs mtd_num):')
        if self.ubi_devices:
            for ubi, parent in self.ubi_devices:
                result.append(f' ubi{ubi} использует mtd{parent}')
        else:
            result.append(' Сведения отсутствуют — не делаем предположений.')
        result.append('UBI-тома (имена приведены как метаданные, без чтения содержимого):')
        if self.ubi_volumes:
            for ubi, vol, name in self.ubi_volumes:
                result.append(f' ubi{ubi}_{vol}: {name}')
        else:
            result.append(' Сведения отсутствуют — не делаем предположений.')
        result.extend([
            '',
            'Ограничения: одинаковые названия MTD и UBI не доказывают совпадение данных.',
            'Сумма объёмов /proc/mtd может включать представления UBI поверх физических MTD.',
            'Резервное копирование ВСЕХ разделов в этой версии заблокировано.',
            'ART и bdata ранее копировались отдельно и повторно здесь НЕ читаются.',
        ])
        return result


def parse_topology(raw: str, plan: BackupPlan) -> Topology:
    """Reject malformed/duplicate data, never silently declare unknown as physical."""
    if len(raw) > 32 * 1024 or '\x00' in raw or not raw.strip():
        raise SafetyError('Не удалось получить таблицу типов MTD/UBI из sysfs.')
    types: dict[int, str] = {}
    devices: dict[int, int] = {}
    volumes: dict[tuple[int, int], str] = {}
    allowed = {p.number for p in plan.partitions}
    for line in raw.splitlines():
        if not line:
            continue
        if (m := MTD_LINE.fullmatch(line)):
            index = int(m.group(1))
            if index not in allowed or index in types:
                raise SafetyError('Получены противоречивые данные sysfs о MTD.')
            types[index] = m.group(2).lower()
        elif (m := UBI_LINE.fullmatch(line)):
            ubi, parent = int(m.group(1)), int(m.group(2))
            if ubi in devices or parent not in allowed:
                raise SafetyError('Получены противоречивые данные sysfs об UBI.')
            devices[ubi] = parent
        elif (m := VOL_LINE.fullmatch(line)):
            ubi, vol = int(m.group(1)), int(m.group(2))
            if (ubi, vol) in volumes:
                raise SafetyError('Дублирующиеся записи о томах UBI.')
            volumes[(ubi, vol)] = m.group(3)
        else:
            raise SafetyError('Данные sysfs содержат неожиданные строки; вывод не используется.')
    if not types:
        raise SafetyError('Типы MTD в /sys/class/mtd недоступны. Вывод не строится.')
    if any(ubi not in devices for ubi, _ in volumes):
        raise SafetyError('Для одного из томов UBI не удалось проверить родительский контейнер.')
    return Topology(plan,
                    tuple(sorted(types.items())), tuple(sorted(devices.items())),
                    tuple((ubi, vol, name) for (ubi, vol), name in sorted(volumes.items())))


def inspect_topology(session, expected_layout: str) -> Topology:
    """Recheck UID and MTD layout, then read only kernel sysfs metadata."""
    plan = inspect_backup(session)
    if plan.layout_fingerprint != expected_layout:
        raise SafetyError('Карта MTD изменилась. Диагностика UBI остановлена.')
    rc, text, _ = session.run(TOPOLOGY_COMMAND, timeout=35, limit=36*1024)
    if rc != 0:
        raise SafetyError('Сведения sysfs MTD/UBI не доступны: диагностика прекращена.')
    return parse_topology(text, plan)
