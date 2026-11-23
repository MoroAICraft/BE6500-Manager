"""Non-mutating verification of the web administrator session.

Does NOT call the command-injection endpoint, change a password, or touch SSH.
The short-lived session token is dropped after the check.
"""
from __future__ import annotations
from .core import SafetyError, strict_identity


def check_web_admin(web, password: str) -> bool:
    """Verify an authenticated web session for the exact previously diagnosed RN02.

    Note: an ordinary login may update the router's session bookkeeping/logs.
    No configuration-changing router API is invoked by this function.
    """
    strict_identity(web.identity)
    if not web.scheme:
        raise SafetyError('Сначала выполните диагностику RN02 / 1.0.64.')
    if not password:
        raise SafetyError('Введите пароль веб-администратора; пустой пароль не проверяется автоматически.')
    try:
        # Only the usual nonce-based admin login, never legacy cleartext fallback.
        web.login(password, allow_legacy=False)
        web.recheck()
        if not web.token:
            raise SafetyError('Не удалось подтвердить веб-сессию администратора.')
        return True
    finally:
        # Do not hold a privileged stok in a long-lived GUI object.
        web.token = ''
