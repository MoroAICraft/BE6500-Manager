"""MiWiFi session, explicitly scoped to one verified LAN device.

Uses urllib only. No environment proxies, automatic redirects, TLS bypass,
credential logging, silent HTTP authentication retries or model overrides.
"""
from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass
import re
import secrets
import ssl
import time
from urllib import request, parse, error
from .core import Identity, SafetyError, parse_web_identity, strict_identity, validate_target


class AmbiguousActivationError(SafetyError):
    """Network failed during the activation request: it might have reached the router."""


@dataclass(frozen=True)
class ActivationReply:
    """Safe metadata only. Never holds URLs, response bodies, session tokens or passwords.

    'reported_ok' confirms only the HTTP application's status, NOT successful SSH.
    A nonzero Xiaomi application code does not establish whether the attempted
    command had side effects; stage.activate still observes port 22 read-only.
    """
    kind: str
    http_status: int | None = None
    device_code: int | None = None


def classify_activation_body(raw: str) -> ActivationReply:
    """Classify a bounded HTTP-2xx response without logging or retaining its body."""
    if not isinstance(raw, str) or not raw or len(raw) > 256 * 1024:
        return ActivationReply('unclassified')
    try:
        data = json.loads(raw)
    except ValueError:
        return ActivationReply('unclassified')
    if not isinstance(data, dict):
        return ActivationReply('unclassified')
    code = data.get('code')
    if type(code) is int and -99999999 <= code <= 99999999:
        return ActivationReply('reported_ok' if code == 0 else 'device_refused',
                               device_code=code)
    if isinstance(code, str) and re.fullmatch(r'-?\d{1,8}', code):
        parsed_code = int(code)
        return ActivationReply('reported_ok' if parsed_code == 0 else 'device_refused',
                               device_code=parsed_code)
    return ActivationReply('unclassified')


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

    def activate_request(self, payload: str) -> ActivationReply:
        """One request only; return sanitized response metadata, never raw HTTP text.

        The POST may have caused side effects even if the router sends a refusal.
        Callers must never retry automatically. Observing SSH independently is safe.
        """
        strict_identity(self.identity)
        if not self.token:
            raise SafetyError('Нет подтверждённой сессии веб-администратора.')
        self.recheck()
        # No redirects or URLs in logs: the URL embeds an admin session token.
        try:
            raw = self._fetch(self.scheme,
                              f';stok={self.token}/api/device_security/local_access/set_global_enable',
                              {'mac':payload,'enable':'1'})
        except error.HTTPError as exc:
            # HTTPError subclasses URLError: handle it first. Do not read the
            # error body, redirect Location header or authenticated request URL.
            status = exc.code if type(exc.code) is int and 100 <= exc.code <= 599 else None
            return ActivationReply('http_refused', http_status=status)
        except (error.URLError, TimeoutError, OSError):
            # A network error cannot prove that the router did not run the POST.
            raise AmbiguousActivationError('Транспортный сбой при активации SSH; повтор запрещён.') from None
        return classify_activation_body(raw)
