"""F6 read-only Dual WAN stock-template check.

An active bind overlay makes the underlying stock file inaccessible. Never
claim a match under an overlay is proof of the original baseline. No writes.
"""
from .core import SafetyError
from .ruen_v11_rebase import DUALWAN_PATH, STOCK_DUALWAN_SHA

PROTOCOL = 'BE6500_RUEN_V11_DUALWAN_LIVE_READONLY_F6'


def command():
    return '\n'.join((
        '[ "$(id -u)" = 0 ] || exit 10',
        '[ -r /proc/self/mountinfo ] || exit 11',
        'lang=$(uci -q get luci.main.lang 2>/dev/null) || lang=unknown',
        'case "$lang" in zh_cn) printf "language=zh_cn\\n";; unknown|"") printf "language=unknown\\n";; *) printf "language=other\\n";; esac',
        "if awk '$5 ~ /^\\/usr\\/lib\\/lua\\/luci(\\/|$)/{n++} END{exit (n!=0)}' /proc/self/mountinfo; then",
        '  printf "luci_mounts=none\\n"',
        'else',
        '  printf "luci_mounts=present\\n"',
        'fi',
        # No private content leaves the router. Only fixed classification.
        'if [ -f '+DUALWAN_PATH+' ] && [ ! -L '+DUALWAN_PATH+' ]; then',
        '  if [ "$(stat -c %s:%h '+DUALWAN_PATH+' 2>/dev/null)" = 10349:1 ] && '
        '[ "$(sha256sum '+DUALWAN_PATH+' | cut -d " " -f1)" = '+STOCK_DUALWAN_SHA+' ]; then',
        '    printf "dualwan=match\\n"',
        '  else printf "dualwan=mismatch\\n"; fi',
        'else printf "dualwan=missing_or_symlink\\n"; fi',
        'printf "END|'+PROTOCOL+'\\n"',
    ))


class Report:
    def __init__(self, language, mounts, dualwan):
        self.language, self.mounts, self.dualwan=language, mounts, dualwan
    def text(self, lang='ru'):
        if self.mounts=='present':state='DEFERRED_ACTIVE_LUCI_OVERLAY'
        elif self.dualwan=='match':state='LIVE_DUALWAN_STAGE8_MATCH_READONLY'
        else:state='STOP_LIVE_DUALWAN_BASELINE_MISMATCH'
        return '\n'.join((
            'BE6500 RN02 / 1.0.64 — v11 Dual WAN live baseline',
            'protocol='+PROTOCOL,'state='+state,
            'language='+self.language,'luci_mounts='+self.mounts,
            'dualwan_sha256_pinned='+STOCK_DUALWAN_SHA,
            'dualwan_live_class='+self.dualwan,
            'underlying_stock_proven='+('YES' if state=='LIVE_DUALWAN_STAGE8_MATCH_READONLY' else 'NO'),
            'read_only=YES','router_write=NONE',
            'private_contents_exported=NO','trial_retry_authorized=NO',
            'permanent_install=NO','ssh_root_modified=NO','firewall_modified=NO',''))


def inspect(session):
    try: rc,out,err=session.run(command(),timeout=25,limit=512)
    except Exception: raise SafetyError('v11: не удалось прочитать исходный Dual WAN; без изменений.') from None
    if rc!=0 or err.strip(): raise SafetyError('v11: проверка Dual WAN завершилась отказом; без изменений.')
    lines=out.splitlines()
    if len(lines)!=4 or lines[-1]!='END|'+PROTOCOL:
        raise SafetyError('v11: неверный формат ответа Dual WAN; отказ.')
    keys=('language','luci_mounts','dualwan')
    vals=[]
    for key,line in zip(keys,lines[:3]):
        if not line.startswith(key+'='):raise SafetyError('v11: нарушен порядок ответа; отказ.')
        vals.append(line[len(key)+1:])
    if vals[0] not in ('zh_cn','other','unknown') or vals[1] not in ('none','present') or vals[2] not in ('match','mismatch','missing_or_symlink'):
        raise SafetyError('v11: неопознанный статус Dual WAN; отказ.')
    return Report(*vals)
