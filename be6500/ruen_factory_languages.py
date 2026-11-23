"""RN02 1.0.64 initial LuCI language entries: narrowly managed and reversible.

Never copies or exports the user's LuCI config. Only accepts the standard
`config internal languages` section and a valid Chinese locale. A marker in
our owned /data directory records which options were absent at installation.
Changes are never made before the exact stock-template preflight passes.
"""
from __future__ import annotations
from .core import SafetyError
from . import ruen_v11_persistent_f18 as f18

PROTOCOL='BE6500_RUEN_V11_FACTORY_LANG_0_1_39_80'
MARKER=f18.ROOT+'/luci_added'
STAGED=f18.STAGE+'/luci_added'
MODES=('none','ru','en','both')
RU='Русский'
EN='English'


def _safe_luci():
    return [
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -f /etc/config/luci ] && [ ! -L /etc/config/luci ] || exit 12',
        '[ "$(stat -c %u:%g:%h /etc/config/luci 2>/dev/null)" = 0:0:1 ] || exit 13',
        '[ "$(uci -q get luci.languages 2>/dev/null)" = internal ] || exit 14',
        '[ -n "$(uci -q get luci.languages.zh_cn 2>/dev/null)" ] || exit 15',
        '[ -z "$(uci -q changes luci 2>/dev/null)" ] || exit 16',
        'case "$(uci -q get luci.main.lang 2>/dev/null)" in zh_cn|ru|en) ;; *) exit 17;; esac',
    ]


def _classifier():
    return [
        'if r=$(uci -q get luci.languages.ru 2>/dev/null); then',
        '  [ "$r" = "Русский" ] || exit 18',
        '  need_ru=no',
        'else',
        '  [ "$?" = 1 ] && [ -z "$r" ] || exit 19',
        '  need_ru=yes',
        'fi',
        'if e=$(uci -q get luci.languages.en 2>/dev/null); then',
        '  [ "$e" = English ] || exit 20',
        '  need_en=no',
        'else',
        '  [ "$?" = 1 ] && [ -z "$e" ] || exit 21',
        '  need_en=yes',
        'fi',
    ]


def _mode_from_flags():
    return [
        'mode=none',
        'if [ "$need_ru" = yes ]; then mode=ru; fi',
        'if [ "$need_en" = yes ]; then',
        '  if [ "$mode" = ru ]; then mode=both; else mode=en; fi',
        'fi',
    ]


def initial_state_command():
    return '\n'.join(_safe_luci()+[
        '[ "$(uci -q get luci.main.lang 2>/dev/null)" = zh_cn ] || exit 22',
    ]+_classifier()+_mode_from_flags()+[
        'printf "LANG_MODE=%s\\n" "$mode"',
    ])


def inspect_initial(session):
    out=f18._run(session, initial_state_command(),None,'stock_luci_language_inventory',limit=96)
    if out not in tuple('LANG_MODE='+m+'\n' for m in MODES):
        raise SafetyError('Установка: языковая конфигурация не соответствует штатной RN02 1.0.64. '
                          'Никаких изменений не выполнялось.')
    return out.strip().split('=',1)[1]


def stage_marker(session,mode):
    if mode not in MODES:raise SafetyError('Внутреннее состояние локализации неизвестно.')
    f18._stream(session,STAGED,mode.encode('ascii'),'luci_languages_ownership')


def _owned_marker():
    return [
        '[ -d '+f18.ROOT+' ] && [ ! -L '+f18.ROOT+' ] || exit 30',
        '[ "$(stat -c %a:%u:%g '+f18.ROOT+' 2>/dev/null)" = 700:0:0 ] || exit 31',
        '[ -f '+f18.ROOT+'/owner ] && [ ! -L '+f18.ROOT+'/owner ] || exit 32',
        '[ "$(cat '+f18.ROOT+'/owner 2>/dev/null)" = '+f18.OWNER+' ] || exit 33',
        '[ -f '+MARKER+' ] && [ ! -L '+MARKER+' ] || exit 34',
        '[ "$(stat -c %a:%u:%g:%h '+MARKER+' 2>/dev/null)" = 600:0:0:1 ] || exit 35',
        'mode=$(cat '+MARKER+' 2>/dev/null) || exit 36',
        'case "$mode" in none|ru|en|both) ;; *) exit 37;; esac',
    ]


def _apply_lines():
    # All exit paths refuse to replace a pre-existing nonstandard value.
    # In cron context, fail closed without exposing router configuration.
    x=_safe_luci()+_classifier()+[
        'if [ "$need_ru" = yes ]; then',
        '  case "$mode" in ru|both) ;; *) exit 38;; esac',
        'fi',
        'if [ "$need_en" = yes ]; then',
        '  case "$mode" in en|both) ;; *) exit 39;; esac',
        'fi',
        'if [ "$need_ru" = yes ]; then',
        '  uci -q set luci.languages.ru="Русский" || { uci -q revert luci.languages.ru >/dev/null 2>&1; uci -q revert luci.languages.en >/dev/null 2>&1; exit 40; }',
        'fi',
        'if [ "$need_en" = yes ]; then',
        '  uci -q set luci.languages.en=English || { uci -q revert luci.languages.ru >/dev/null 2>&1; uci -q revert luci.languages.en >/dev/null 2>&1; exit 41; }',
        'fi',
        'if [ "$need_ru" = yes ] || [ "$need_en" = yes ]; then',
        '  uci -q commit luci || { uci -q revert luci.languages.ru >/dev/null 2>&1; uci -q revert luci.languages.en >/dev/null 2>&1; exit 42; }',
        'fi',
        '[ "$(uci -q get luci.languages.ru 2>/dev/null)" = "Русский" ] || exit 43',
        '[ "$(uci -q get luci.languages.en 2>/dev/null)" = English ] || exit 44',
        '[ -z "$(uci -q changes luci 2>/dev/null)" ] || exit 45',
    ]
    return x


def apply_command():
    # At first installation only, reject a concurrent administrator change.
    # The boot continuation deliberately accepts values that we already set.
    fresh=_classifier()+_mode_from_flags()+[
        'want=$(cat '+MARKER+' 2>/dev/null) || exit 46',
        '[ "$mode" = "$want" ] || exit 47',
    ]
    return '\n'.join(_owned_marker()+_safe_luci()+fresh+_apply_lines()+['printf "LANG_READY\\n"'])


def apply_initial(session):
    f18._run(session,apply_command(),'LANG_READY\n','install_missing_luci_languages')


def boot_block():
    """Called only after the startup owner and mount-count gates have passed.

    On devices where /etc/config/luci is RAM-backed, a new boot may lose
    manager-added options. Restore only options documented by our marker;
    never overwrite a changed value or touch SSH/firewall.
    """
    source=_owned_marker()+_apply_lines()
    # A cron script must NEVER propagate an opaque error or keep retrying a
    # partly changed state; after failure, next cron tick will fail closed.
    return '\n'.join([
        '# Managed RN02 1.0.64 LuCI language options; fails closed before F19 overlays.',
        *source,
    ])+'\n'


def preflight_accept_missing(preflight:str):
    """Relax ONLY two pre-install language-option checks, not stock hashes."""
    old_ru='[ "$(uci -q get luci.languages.ru 2>/dev/null)" = "Русский" ] || exit 16'
    old_en='[ "$(uci -q get luci.languages.en 2>/dev/null)" = English ] || exit 17'
    if preflight.count(old_ru)!=1 or preflight.count(old_en)!=1:
        raise SafetyError('Штатная проверка F19 изменилась: безопасная установка невозможна.')
    replacement='\n'.join([
        '[ "$(uci -q get luci.languages 2>/dev/null)" = internal ] || exit 16',
        '[ -n "$(uci -q get luci.languages.zh_cn 2>/dev/null)" ] || exit 16',
        *_classifier(),
    ])
    result=preflight.replace(old_ru,replacement,1).replace(old_en,'# en language state verified above',1)
    if 'mount -o bind' in result or len(result.encode())>8500:
        raise SafetyError('Изменился состав подготовительных проверок F19.')
    return result


def _restore_lines():
    # During cleanup we only remove entries that were absent BEFORE our install.
    return _safe_luci()+_classifier()+[
        '# Existing values of the managed keys are either ours or absent.',
        'change=no',
        'case "$mode" in',
        '  ru|both)',
        '    if [ "$need_ru" = no ]; then uci -q delete luci.languages.ru || { uci -q revert luci.languages.ru >/dev/null 2>&1; exit 49; }; change=yes; fi;;',
        'esac',
        'case "$mode" in',
        '  en|both)',
        '    if [ "$need_en" = no ]; then uci -q delete luci.languages.en || { uci -q revert luci.languages.ru >/dev/null 2>&1; uci -q revert luci.languages.en >/dev/null 2>&1; exit 50; }; change=yes; fi;;',
        'esac',
        'if [ "$change" = yes ]; then',
        '  uci -q commit luci || { uci -q revert luci.languages.ru >/dev/null 2>&1; uci -q revert luci.languages.en >/dev/null 2>&1; exit 51; }',
        'fi',
        'case "$mode" in ru|both) ! uci -q get luci.languages.ru >/dev/null 2>&1 || exit 52;; esac',
        'case "$mode" in en|both) ! uci -q get luci.languages.en >/dev/null 2>&1 || exit 53;; esac',
        '[ -z "$(uci -q changes luci 2>/dev/null)" ] || exit 54',
    ]


def restore_command():
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        '[ -d '+f18.ROOT+' ] && [ ! -L '+f18.ROOT+' ] || exit 12',
        '[ -f '+f18.ROOT+'/owner ] && [ ! -L '+f18.ROOT+'/owner ] || exit 13',
        '[ "$(cat '+f18.ROOT+'/owner 2>/dev/null)" = '+f18.OWNER+' ] || exit 14',
        '[ -f '+f18.CRON+' ] && [ ! -L '+f18.CRON+' ] || exit 15',
        'if grep -F -q "'+f18.ROOT+'" '+f18.CRON+'; then exit 16; fi',
        '[ "$(uci -q get luci.main.lang 2>/dev/null)" = zh_cn ] || exit 17',
        'if [ -e '+MARKER+' ] || [ -L '+MARKER+' ]; then',
        *_owned_marker(),
        *_restore_lines(),
        'fi',
        'printf "LANG_RESTORED\\n"',
    ])


def restore(session):
    f18._run(session,restore_command(),'LANG_RESTORED\n','restore_only_own_language_options')


def read_only_removal_gate():
    """No mutations, detects unknown marker or foreign LuCI values early."""
    return '\n'.join([
        '[ "$(id -u)" = 0 ] || exit 11',
        'if [ -e '+MARKER+' ] || [ -L '+MARKER+' ]; then',
        *_owned_marker(),
        *_safe_luci(),
        *_classifier(),
        'fi',
        'printf "LANG_SAFE\\n"',
    ])


def removal_precheck(session):
    f18._run(session,read_only_removal_gate(),'LANG_SAFE\n','luci_ownership_preflight')
