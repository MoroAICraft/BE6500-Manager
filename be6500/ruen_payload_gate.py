"""Local presence/integrity gate for the offline v6 RU/EN candidate.

This does not perform a router installation. It guarantees the separately
bundled candidate used later is the exact audited offline ZIP.
"""
from __future__ import annotations
import hashlib
import sys
from pathlib import Path
from .core import SafetyError

EXPECTED_SHA256 = '7d71bfe69bbfae5d6d99606f05ce9690f7867c11c751769fae9ca2bdb924582e'
FILE = 'RU_EN_v6_OFFLINE_NOT_FOR_MANUAL_INSTALL.zip'


def candidate_path() -> Path:
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).resolve().parent / 'localization_payload' / FILE
    return Path(__file__).resolve().parent.parent / 'localization_payload' / FILE


def verify_candidate(path: str | Path | None = None) -> bool:
    p = Path(path) if path is not None else candidate_path()
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 2_000_000:
            raise ValueError('not a regular candidate')
        payload = p.read_bytes()
        if hashlib.sha256(payload).hexdigest() != EXPECTED_SHA256:
            raise ValueError('unexpected candidate digest')
        return True
    except (OSError, ValueError):
        raise SafetyError('RU/EN v6: офлайн-кандидат отсутствует или изменён. Ручная установка запрещена.') from None
