"""MiWiFi session, explicitly scoped to one verified LAN device.

Uses urllib only. No environment proxies, automatic redirects, TLS bypass,
credential logging, silent HTTP authentication retries or model overrides.
"""
from __future__ import annotations
import hashlib
import json
import re
import secrets
import ssl
import time
from urllib import request, parse, error
from .core import Identity, SafetyError, parse_web_identity, strict_identity, validate_target


class AmbiguousActivationError(SafetyError):
    """Network failed during the activation request: it might have reached the router."""


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class RouterWeb:
    def __init__(self, ip: str):
        self.ip = validate_target(ip)
        self.opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
        self.scheme = ''
        self.identity = Identity('', '')
        self.mac = ''
        self.nonce_key = ''
        self.encryptmode = 0
        self.token = ''

    def _fetch(self, scheme: str, suffix: str, values: dict | None = None) -> str:
        url = f'{scheme}://{self.ip}/cgi-bin/luci/{suffix}'
        data = parse.urlencode(values).encode('utf-8') if values is not None else None
        req = request.Request(url, data=data, method='POST' if data is not None else 'GET',
                              headers={'User-Agent':'BE6500-Manager/0.1',
                                       'Content-Type':'application/x-www-form-urlencoded'})
        # Default TLS certificate verification. Never silently ignore certificate errors.
        with self.opener.open(req, timeout=8) as resp:
            return resp.read(256 * 1024).decode('utf-8', errors='replace')

    def diagnose(self) -> Identity:
        # Try properly verified HTTPS first, then HTTP on local wired/trusted LAN.
        errors = []
        for scheme in ('https', 'http'):
            try:
                html = self._fetch(scheme, 'web')
                ident = parse_web_identity(html)
                strict_identity(ident)
                self.scheme = scheme
                self.identity = ident
                self.mac = self._get(html, r'\bdeviceId\s*=\s*[\'\"]([^\'\"]+)')
                self.nonce_key = self._get(html, r'\bkey\s*:\s*[\'\"]([^\'\"]+)')
                try:
                    raw = self._fetch(scheme, 'api/xqsystem/init_info')
                    info = json.loads(raw)
                    if isinstance(info, dict) and str(info.get('newEncryptMode', '0')) in ('0', '1'):
                        self.encryptmode = int(info.get('newEncryptMode', 0))
                except (ValueError, error.URLError, TimeoutError, OSError):
                    pass
                return ident
            except SafetyError:
                raise
            except (error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
                errors.append(f'{scheme}: соединение недоступно')
        raise SafetyError('Не удалось получить сведения о модели/прошивке с веб-интерфейса. ' + '; '.join(errors))

    @staticmethod
    def _get(text: str, pattern: str) -> str:
        m = re.search(pattern, text)
        return m.group(1) if m else ''

    def _hash(self, val: str) -> str:
        return (hashlib.sha256 if self.encryptmode == 1 else hashlib.sha1)(val.encode()).hexdigest()

    def recheck(self) -> None:
        """Fail closed if the device at this IP changed since diagnosis."""
        if not self.scheme:
            raise SafetyError('Не выполнена диагностика устройства.')
        try:
            html = self._fetch(self.scheme, 'web')
        except (error.URLError, TimeoutError, OSError) as exc:
            raise SafetyError('Не удалось повторно проверить устройство. Операция заблокирована.') from None
        found = parse_web_identity(html)
        strict_identity(found)
        device_id = self._get(html, r'\bdeviceId\s*=\s*[\'\"]([^\'\"]+)')
        if self.mac and (not device_id or device_id != self.mac):
            raise SafetyError('Идентификатор устройства изменился после диагностики.')

    def login(self, password: str, allow_legacy: bool = False) -> None:
        strict_identity(self.identity)
        if not self.scheme:
            raise SafetyError('Сначала выполните диагностику.')
        self.recheck()
        modes = ['nonce'] + (['plain'] if allow_legacy else [])
        for mode in modes:
            if mode == 'nonce':
                if not (self.mac and self.nonce_key):
                    continue
                nonce = f'0_{self.mac}_{int(time.time())}_{secrets.randbelow(9001) + 1000}'
                account = self._hash(password + self.nonce_key)
                pwd = self._hash(nonce + account)
                fields = {'username':'admin','password':pwd, 'logtype':'2','nonce':nonce}
            else:
                fields = {'username':'admin','password':password,'logtype':'2'}
            try:
                raw = self._fetch(self.scheme, 'api/xqsystem/login', fields)
                parsed = json.loads(raw)
                token = parsed.get('token', '') if isinstance(parsed, dict) else ''
                if not token:
                    token = self._get(raw, r'"token"\s*:\s*"([^"]+)"')
                if isinstance(token, str) and re.fullmatch(r'[A-Za-z0-9_-]{8,256}', token):
                    self.token = token
                    return
            except (error.URLError, TimeoutError, OSError, ValueError):
                pass
        raise SafetyError('Не удалось войти как веб-администратор. Проверьте пароль и режим авторизации.')

    def activate_request(self, payload: str) -> None:
        strict_identity(self.identity)
        if not self.token:
            raise SafetyError('Нет подтверждённой сессии веб-администратора.')
        self.recheck()
        # Must not redirect or log URL (contains authentication token).
        try:
            self._fetch(self.scheme,
                        f';stok={self.token}/api/device_security/local_access/set_global_enable',
                        {'mac':payload,'enable':'1'})
        except (error.URLError, TimeoutError, OSError) as exc:
            # No automatic retry! Request may have reached the device.
            raise AmbiguousActivationError('Запрос завершился неопределённо; не повторяйте его без проверки SSH.') from None
