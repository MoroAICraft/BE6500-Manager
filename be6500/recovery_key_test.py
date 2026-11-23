"""Single-use root SSH public-key trial on a verified owner's RN02.

The web firmware handler is a vulnerability and may alter MAC filters/logs. This
trial is opt-in, does not reset root password, and never transfers the private
key to the router. The *only* intended filesystem write is a temporary guarded
/etc/dropbear/authorized_keys append with exact-backup restore. A scheduled
remote cleanup is a fallback, not a guarantee against power loss or corruption.

Never silently retry a potentially sent web request or overwrite a changed
key file during cleanup. A failed cleanup must be conspicuously reported.
"""
from __future__ import annotations

import hashlib
import http.server
import re
import secrets
import shlex
import threading
import time
from dataclasses import dataclass

from .core import SafetyError, local_ip_for, root_password, strict_identity, validate_target
from .router import AmbiguousActivationError
from .ssh_client import SSHSession
from .stage import build_payload, tcp_open

_CB = re.compile(r'^http://(?:10|172|192)\.[0-9.:]+/R[0-9A-F]{32}$')
_KEY = re.compile(r'^ssh-rsa [A-Za-z0-9+/=]{100,1200} be6500-trial-[0-9a-f]{16}$')
_TAG = re.compile(r'^[0-9a-f]{16}$')
_DIGEST = re.compile(r'^[0-9a-f]{64}$')
_CHALLENGE = re.compile(r'^[0-9a-f]{32}$')


@dataclass(frozen=True)
class KeyTrialResult:
    authenticated: bool
    cleaned: bool
    detail: str


def _validate(public_key: str, tag: str) -> None:
    if not _TAG.fullmatch(tag) or not _KEY.fullmatch(public_key):
        raise SafetyError('Некорректные временные параметры SSH-ключа.')
    if public_key.rsplit('-', 1)[-1] != tag:
        raise SafetyError('Маркер тестового ключа не совпадает.')


def make_cleanup_script(public_key: str, tag: str) -> str:
    """Idempotent guarded cleanup. C=cleaned, A=already absent, F=unsafe."""
    _validate(public_key, tag)
    # Quoted constants; no user serial/password or shell directives in parameters.
    script = f'''#!/bin/sh
umask 077
D=/etc/dropbear
AK="$D/authorized_keys"
STATE="$D/.be6500-trial-{tag}.state"
BAK="$D/.be6500-trial-{tag}.bak"
TMP="$D/.be6500-trial-{tag}.tmp"
PUB='{public_key}'
[ "$(id -u 2>/dev/null)" = 0 ] || {{ echo F; exit 1; }}
[ -d "$D" ] && [ ! -L "$D" ] && [ ! -L "$AK" ] && \
  [ ! -L "$STATE" ] && [ ! -L "$BAK" ] && [ ! -L "$TMP" ] || {{ echo F; exit 1; }}
[ ! -e "$AK" ] || [ -f "$AK" ] || {{ echo F; exit 1; }}
[ ! -e "$BAK" ] || [ -f "$BAK" ] || {{ echo F; exit 1; }}
[ ! -e "$TMP" ] || [ -f "$TMP" ] || {{ echo F; exit 1; }}
if [ ! -e "$STATE" ]; then
    # On a partial install, remove orphan files only if the original
    # authorized_keys is provably unchanged.
    if [ -f "$AK" ] && grep -F -x "$PUB" "$AK" >/dev/null 2>&1; then
        echo F; exit 1
    fi
    if [ -f "$BAK" ]; then
        [ -f "$AK" ] || {{ echo F; exit 1; }}
        ORIG="$(sha256sum "$BAK" 2>/dev/null)"; ORIG=${{ORIG%% *}}
        CUR="$(sha256sum "$AK" 2>/dev/null)"; CUR=${{CUR%% *}}
        [ -n "$ORIG" ] && [ "$CUR" = "$ORIG" ] || {{ echo F; exit 1; }}
        rm -f "$BAK" || {{ echo F; exit 1; }}
    fi
    [ ! -e "$TMP" ] || rm -f "$TMP" || {{ echo F; exit 1; }}
    echo A; exit 0
fi
[ -f "$STATE" ] || {{ echo F; exit 1; }}
IFS=' ' read -r KIND EXPECT < "$STATE"
case "$KIND" in E|N) ;; *) echo F; exit 1 ;; esac
case "$EXPECT" in *[!0-9a-f]*|'') echo F; exit 1 ;; esac
[ "${{#EXPECT}}" = 64 ] || {{ echo F; exit 1; }}
if [ -f "$AK" ]; then
    H="$(sha256sum "$AK" 2>/dev/null)"; H=${{H%% *}}
else
    H=
fi
if [ "$H" = "$EXPECT" ]; then
    # Completed install: restore exact original content and metadata.
    if [ "$KIND" = E ]; then
        [ -f "$BAK" ] || {{ echo F; exit 1; }}
        mv -f "$BAK" "$AK" || {{ echo F; exit 1; }}
    else
        [ ! -e "$BAK" ] || {{ echo F; exit 1; }}
        rm -f "$AK" || {{ echo F; exit 1; }}
    fi
else
    # Failed install after state write but before atomic rename.
    if [ "$KIND" = E ] && [ -f "$BAK" ] && [ -f "$AK" ]; then
        ORIG="$(sha256sum "$BAK" 2>/dev/null)"; ORIG=${{ORIG%% *}}
        [ -n "$ORIG" ] && [ "$ORIG" = "$H" ] || {{ echo F; exit 1; }}
        rm -f "$BAK" || {{ echo F; exit 1; }}
    elif [ "$KIND" = N ] && [ ! -e "$AK" ] && [ ! -e "$BAK" ]; then
        :
    else
        echo F; exit 1
    fi
fi
[ ! -e "$TMP" ] || rm -f "$TMP" || {{ echo F; exit 1; }}
rm -f "$STATE" || {{ echo F; exit 1; }}
echo C
'''
    return script


def make_etc_guarded_cleanup_script(public_key: str, tag: str) -> str:
    """Restore temporary key *and* exact /etc mode, independently.

    Failure of key cleanup never skips restoring the directory mode; a changed
    directory mode is not overwritten. Missing/altered state fails closed.
    """
    _validate(public_key, tag)
    ordinary = make_cleanup_script(public_key, tag)
    quote = shlex.quote(ordinary)
    return f'''#!/bin/sh
umask 077
D=/etc/dropbear
MS="$D/.be6500-trial-{tag}.etcmode"
ETCD=/etc
ETCSTATUS=F
[ "$(id -u 2>/dev/null)" = 0 ] || {{ echo F; exit 1; }}
# Never read a symlink as an ownership or mode record.
if [ ! -L "$MS" ] && [ -f "$MS" ] && [ -d "$ETCD" ] && [ ! -L "$ETCD" ] && \
   command -v stat >/dev/null 2>&1 && command -v chmod >/dev/null 2>&1; then
    read -r OLD NEW EXTRA < "$MS"
    case "$OLD:$NEW" in
        *[!0-7:]*|'') ;;
        *)
            case "$OLD" in [0-7][0-7][0-7])
                case "$NEW" in [0-7][0-7][0-7])
                    WANT="$(printf '%o' "$((0$OLD & 0755))")"
                    if [ "$WANT" = "$NEW" ] && [ "$OLD" != "$NEW" ] && [ -z "$EXTRA" ] && \
                       [ "$(stat -c %u "$ETCD" 2>/dev/null)" = 0 ]; then
                        CURRENT="$(stat -c %a "$ETCD" 2>/dev/null)"
                        if [ "$CURRENT" = "$NEW" ] || [ "$CURRENT" = "$OLD" ]; then
                            if chmod "$OLD" "$ETCD" && \
                               [ "$(stat -c %a "$ETCD" 2>/dev/null)" = "$OLD" ] && \
                               rm -f "$MS"; then
                                ETCSTATUS=C
                            fi
                        fi
                    fi ;;
                esac ;;
            esac ;;
    esac
elif [ ! -e "$MS" ] && [ ! -L "$MS" ]; then
    ETCSTATUS=A
fi
# Continue removing the key regardless of whether mode repair succeeded.
KEYRESULT="$(/bin/sh -c {quote} 2>/dev/null)"
KEYRC=$?
if [ "$KEYRC" = 0 ] && [ "$ETCSTATUS" = C ] && \
   {{ [ "$KEYRESULT" = C ] || [ "$KEYRESULT" = A ]; }}; then
    echo C; exit 0
fi
if [ "$KEYRC" = 0 ] && [ "$KEYRESULT" = A ] && [ "$ETCSTATUS" = A ]; then
    echo A; exit 0
fi
echo F
exit 1
'''


def make_install_script(callback: str, challenge: str, expected_sn_digest: str,
                        public_key: str, tag: str, lifetime: int = 180, *, guard_etc: bool = False) -> bytes:
    if not _CB.fullmatch(callback) or not _CHALLENGE.fullmatch(challenge) or not _DIGEST.fullmatch(expected_sn_digest):
        raise SafetyError('Недопустимые контрольные параметры операции.')
    _validate(public_key, tag)
    if lifetime != 180:
        raise SafetyError('Срок действия тестового ключа фиксирован: 180 секунд.')
    cleanup = (make_etc_guarded_cleanup_script(public_key, tag) if guard_etc
               else make_cleanup_script(public_key, tag))
    etc_checks = (''' && [ -d "$ETCD" ] && [ ! -L "$ETCD" ] &&
   command -v stat >/dev/null 2>&1 && command -v chmod >/dev/null 2>&1''' if guard_etc else '')
    etc_preflight = (f'''        [ ! -e "$D/.be6500-trial-{tag}.etcmode" ] && [ ! -L "$D/.be6500-trial-{tag}.etcmode" ] || exit 1
        [ "$(stat -c %u "$D" 2>/dev/null)" = 0 ] || exit 1
        DMODE="$(stat -c %a "$D" 2>/dev/null)"
        case "$DMODE" in [0-7][0-7][0-7]) ;; *) exit 1 ;; esac
        [ "$((0$DMODE & 022))" -eq 0 ] || exit 1
        OLD="$(stat -c %a "$ETCD" 2>/dev/null)"
        OWNER="$(stat -c %u "$ETCD" 2>/dev/null)"
        [ "$OWNER" = 0 ] || exit 1
        case "$OLD" in [0-7][0-7][0-7]) ;; *) exit 1 ;; esac
        [ "$((0$OLD & 022))" -ne 0 ] || exit 1
        NEW="$(printf '%o' "$((0$OLD & 0755))")"
''' if guard_etc else '')
    # Temporary mode record is written BEFORE /etc is chmodded and BEFORE the
    # watchdog is spawned; no mode change if any step fails.
    etc_prepare = (f'''        printf '%s %s\\n' "$OLD" "$NEW" > "$D/.be6500-trial-{tag}.etcmode" || exit 1
        chmod 600 "$D/.be6500-trial-{tag}.etcmode" || exit 1
''' if guard_etc else '')
    etc_apply = ('''        chmod "$NEW" "$ETCD" || exit 1
        [ "$(stat -c %a "$ETCD" 2>/dev/null)" = "$NEW" ] || exit 1
''' if guard_etc else '')
    # Timed cleanup is deliberately detached; its own code checks stage hash and
    # will NOT overwrite authorized_keys if anyone changed it meanwhile.
    cleanup_command = shlex.quote(cleanup)
    script = f'''#!/bin/sh
umask 077
RESULT=N
D=/etc/dropbear
AK="$D/authorized_keys"
TMP="$D/.be6500-trial-{tag}.tmp"
BAK="$D/.be6500-trial-{tag}.bak"
STATE="$D/.be6500-trial-{tag}.state"
PUB='{public_key}'
ETCD=/etc
if [ "$(id -u 2>/dev/null)" = 0 ] && [ -d "$D" ] && [ ! -L "$D" ] && [ ! -L "$AK" ] && \\
   {{ [ ! -e "$AK" ] || [ -f "$AK" ]; }} && \\
   [ ! -e "$TMP" ] && [ ! -L "$TMP" ] && [ ! -e "$BAK" ] && [ ! -L "$BAK" ] && [ ! -e "$STATE" ] && [ ! -L "$STATE" ] && \\
   command -v sha256sum >/dev/null 2>&1 && command -v cp >/dev/null 2>&1 && \\
   command -v mv >/dev/null 2>&1 && command -v sleep >/dev/null 2>&1{etc_checks}; then
    V="$(nvram get SN 2>/dev/null)"
    H="$(printf '%s' '{challenge}:'"$V" | sha256sum 2>/dev/null)"; H=${{H%% *}}
    if [ -n "$V" ] && [ "$H" = '{expected_sn_digest}' ]; then
{etc_preflight}        KIND=N
        if [ -f "$AK" ]; then
            KIND=E
            cp -p "$AK" "$BAK" || exit 1
            cp "$AK" "$TMP" || exit 1
        else
            : > "$TMP" || exit 1
        fi
        printf '\\n%s\\n' "$PUB" >> "$TMP" || exit 1
        chmod 600 "$TMP" || exit 1
        H="$(sha256sum "$TMP" 2>/dev/null)"; H=${{H%% *}}
        printf '%s %s\\n' "$KIND" "$H" > "$STATE" || exit 1
        chmod 600 "$STATE" || exit 1
{etc_prepare}        ( sleep {lifetime}; /bin/sh -c {cleanup_command} >/dev/null 2>&1 ) </dev/null >/dev/null 2>&1 &
        mv -f "$TMP" "$AK" || exit 1
{etc_apply}        RESULT=R
    fi
fi
/usr/bin/curl -fsS -m 6 -o /dev/null '{callback}/'"$RESULT" >/dev/null 2>&1
'''
    return script.encode('ascii')


def make_web_cleanup_script(callback: str, public_key: str, tag: str,
                            *, guard_etc: bool = False) -> bytes:
    if not _CB.fullmatch(callback):
        raise SafetyError('Недопустимый адрес подтверждения очистки.')
    _validate(public_key, tag)
    # No SN, password, file contents or full script output in the callback.
    cleanup = (make_etc_guarded_cleanup_script(public_key, tag) if guard_etc
               else make_cleanup_script(public_key, tag))
    return (
        '#!/bin/sh\nRESULT="$(/bin/sh -c ' + shlex.quote(cleanup) + ' 2>/dev/null)"\n'
        'case "$RESULT" in C|A) ;; *) RESULT=F ;; esac\n'
        "/usr/bin/curl -fsS -m 6 -o /dev/null '" + callback + "/'\"$RESULT\" >/dev/null 2>&1\n"
    ).encode('ascii')


class TrialStage:
    """Exact-IP, one-download, one-result callback per explicit web action."""
    def __init__(self, ip: str, script_factory):
        self.target = validate_target(ip)
        self.bind = local_ip_for(self.target)
        token = secrets.token_hex(16).upper()
        self.path, self.reply_path = '/S' + token, '/R' + token
        self.downloaded, self.completed = threading.Event(), threading.Event()
        self.result = None
        self._claimed = False
        self._lock = threading.Lock()
        owner = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.client_address[0] != owner.target:
                    self.send_error(404); return
                if self.path == owner.path:
                    with owner._lock:
                        if owner._claimed:
                            self.send_error(410); return
                        owner._claimed = True
                    payload = script_factory('http://' + owner.bind + ':'
                                             + str(owner.server.server_port) + owner.reply_path)
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/plain; charset=us-ascii')
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    try:
                        self.wfile.write(payload)
                        self.wfile.flush()
                        owner.downloaded.set()
                    except OSError:
                        pass
                    return
                if self.path.startswith(owner.reply_path + '/') and owner.downloaded.is_set():
                    code = self.path[len(owner.reply_path)+1:]
                    if code not in ('R','N','C','A','F'):
                        self.send_error(400); return
                    with owner._lock:
                        if owner.result is not None:
                            self.send_error(410); return
                        owner.result = code
                    self.send_response(204)
                    self.end_headers()
                    owner.completed.set()
                    return
                self.send_error(404)
            def log_message(self, *_):
                pass
        try:
            self.server = http.server.ThreadingHTTPServer((self.bind, 0), Handler)
        except OSError:
            raise SafetyError('Не удалось запустить временный сервер теста SSH-ключа.') from None
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def payload(self):
        return build_payload(f'{self.bind}:{self.server.server_port}', self.path)

    def __enter__(self):
        self.thread.start(); return self

    def __exit__(self, *_):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)


def _web_action(web, admin_password: str, factory, cancel, on_progress) -> str:
    """One invocation per stage, never retry an ambiguous response."""
    strict_identity(web.identity)
    web.recheck()
    web.login(admin_password, allow_legacy=False)
    try:
        web.recheck()
        with TrialStage(web.ip, factory) as stage:
            if cancel.is_set():
                raise SafetyError('Остановлено до веб-запроса.')
            try:
                web.activate_request(stage.payload)
            except AmbiguousActivationError:
                on_progress('Ответ веб-запроса неопределённый; ожидаем одноразовый ответ без повтора.')
            deadline = time.monotonic() + 24
            while time.monotonic() < deadline:
                # Once the action may have executed, cancellation cannot skip
                # cleanup. Do not abort this wait if a cleanup may be needed.
                if stage.completed.wait(timeout=0.2):
                    return stage.result
            raise SafetyError('Нет подтверждённого ответа веб-операции; её состояние неопределённо.')
    finally:
        web.token = ''


def trial_ssh_key(web, admin_password: str, sn: str, cancel,
                  trust_first, on_progress, *, guard_etc: bool = False,
                  legacy_rsa_signature: bool = False) -> KeyTrialResult:
    """Install once, test pubkey root, attempt cleanup with SSH and web fallback."""
    strict_identity(web.identity)
    root_password(sn)  # validate; computed root password is not used
    if not admin_password or not web.scheme:
        raise SafetyError('Для теста ключа нужен пароль веб-администратора.')
    if cancel.is_set():
        raise SafetyError('Операция отменена до начала.')
    if not tcp_open(web.ip):
        raise SafetyError('Порт SSH закрыт. Сначала включите SSH.')
    try:
        import paramiko
    except ImportError:
        raise SafetyError('Для проверки SSH-ключа требуется Paramiko.') from None
    # Private key stays in RAM; RSA is supported by the existing Paramiko client
    # and many builds of Dropbear; acceptance on RN02 remains a live test.
    key = paramiko.RSAKey.generate(2048)
    tag = secrets.token_hex(8)
    pub = key.get_name() + ' ' + key.get_base64() + ' be6500-trial-' + tag
    _validate(pub, tag)
    challenge = secrets.token_hex(16)
    expected = hashlib.sha256((challenge + ':' + sn).encode()).hexdigest()
    if guard_etc:
        on_progress('Одноразовая проверка: временный SSH-ключ и права /etc, до 180 секунд. Пароль root не меняется.')
    else:
        on_progress('Установка временного публичного ключа на 180 секунд. Пароль root не меняется.')
    tested = False
    cleaned = False
    detail = 'Тест ещё не выполнен.'
    # From the FIRST potentially sent install request onward, ALWAYS attempt
    # cleanup, even when the web callback never arrives or user clicks Cancel.
    may_be_installed = False
    try:
        may_be_installed = True
        code = _web_action(web, admin_password,
            lambda cb: make_install_script(cb, challenge, expected, pub, tag, guard_etc=guard_etc),
            cancel, on_progress)
        if code != 'R':
            raise SafetyError('Роутер не подтвердил установку временного ключа.')
        if cancel.is_set():
            raise SafetyError('Отмена после установки ключа: выполняется очистка.')
        on_progress('Временный ключ установлен. Проверяем вход root без пароля.')
        session_kwargs = {'pkey': key}
        if legacy_rsa_signature:
            session_kwargs['legacy_rsa_signature'] = True
        session = SSHSession(web.ip, '', trust_first, **session_kwargs)
        try:
            session.connect()
            session.verify_root(sn)
            tested = True
            detail = 'Вход по временному SSH-ключу с UID 0 подтверждён.'
        finally:
            if session.transport is not None:
                # Prefer authenticated SSH cleanup; no second vulnerable call.
                try:
                    script = (make_etc_guarded_cleanup_script(pub, tag) if guard_etc
                              else make_cleanup_script(pub, tag))
                    rc, out, _ = session.run('/bin/sh -c ' + shlex.quote(script), timeout=16, limit=256)
                    if rc == 0 and out.strip() in ('C','A'):
                        cleaned = True
                        on_progress('Временный SSH-ключ удалён через проверенную SSH-сессию.')
                except (SafetyError, OSError):
                    pass
                finally:
                    session.close()
        if not tested:
            raise SafetyError('SSH-авторизация по временному ключу не подтверждена.')
    except SafetyError as exc:
        detail = str(exc)
    except Exception:
        detail = 'Неожиданный сбой проверки временного ключа.'
    finally:
        # No cancellation check here: cleanup has priority over cancel.
        if may_be_installed and not cleaned:
            on_progress('Пробуем отдельную очистку временного ключа через веб-доступ.')
            try:
                code = _web_action(web, admin_password,
                    lambda cb: make_web_cleanup_script(cb, pub, tag, guard_etc=guard_etc),
                    threading.Event(), on_progress)
                cleaned = code in ('C','A')
            except (SafetyError, OSError):
                cleaned = False
            if cleaned:
                on_progress('Очистка временного ключа и восстановление прав /etc подтверждены.' if guard_etc
                            else 'Очистка временного SSH-ключа подтверждена.')
            else:
                on_progress('ВНИМАНИЕ: очистка ключа не подтверждена. Автоматическая очистка запланирована на роутере, но не гарантирована.')
        web.token = ''
        key = None
    return KeyTrialResult(tested, cleaned, detail)
