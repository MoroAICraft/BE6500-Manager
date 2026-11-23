"""Factory RN02 LuCI and reversible ownership checks; never contacts a router."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

from be6500 import embedded_ruen_v11 as embedded
from be6500 import ruen_factory_languages as factory
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_clean_release as clean
from be6500.core import SafetyError


class StaticFactoryTests(unittest.TestCase):
    def test_exact_stock_templates_still_pinned(self):
        pkg=embedded.load_approved()
        read= factory.preflight_accept_missing(pkg.preflight)
        self.assertEqual(read.count('sha256sum /usr/lib/lua/luci/view/web/'),7)
        for path in ('g.js.htm','index.htm','apindex.htm','wifi.htm','dual-wan.htm'):
            self.assertIn(path,read)
        self.assertEqual(read.count('mount -o bind'),0)
        self.assertIn('luci.languages.zh_cn',read)
        self.assertIn('need_ru=no',read)
        self.assertNotIn('uci -q set ',read)
        self.assertNotIn('uci -q commit ',read)
    def test_f19_still_five_bind_mounts_and_owner_guard(self):
        pkg=embedded.load_approved()
        s=pkg.startup.decode()
        self.assertEqual(s.count('mount -o bind'),5)
        self.assertEqual(s.count('Managed RN02 1.0.64 LuCI language options'),1)
        self.assertEqual(s.count('Public RN02 / 1.0.64 RAM-overlay preflight'),1)
        self.assertIn(factory.MARKER,s)
        self.assertLess(s.index(factory.MARKER),s.index(embedded.SOURCE_MARKER))
        self.assertIn('uci -q commit luci',s)
        self.assertNotIn('uci set firewall',s)
        self.assertNotIn('rm -rf',s)
    def test_shell_syntax_all_new_commands(self):
        if not shutil.which('sh'):self.skipTest('requires POSIX sh; verified on Linux')
        p=embedded.load_approved()
        all_scripts=[factory.initial_state_command(),factory.apply_command(),
                     factory.boot_block(),factory.restore_command(),
                     factory.read_only_removal_gate(),
                     factory.preflight_accept_missing(p.preflight)]
        for script in all_scripts:
            r=subprocess.run(['sh','-n'],input=script,text=True,capture_output=True)
            self.assertEqual(r.returncode,0,r.stderr)
    def test_preflight_rejects_drift(self):
        with self.assertRaises(SafetyError):factory.preflight_accept_missing('')
    def test_install_stages_marker_before_commit_or_cron(self):
        import inspect
        s=inspect.getsource(embedded.install)
        positions=[s.index(x) for x in ('factory.stage_marker','f18._stream(session,f18.STAGE',
                                       'f18._commit(package.files','factory.apply_initial','f18._cron_activate')]
        self.assertEqual(positions,sorted(positions))
    def test_removal_cleans_added_options_before_data(self):
        import inspect
        s=inspect.getsource(clean.uninstall)
        self.assertLess(s.index('factory.restore(session)'),s.index('_erase_owned_data_command()'))
        erase=clean._erase_owned_data_command()
        self.assertIn('/luci_added',erase)
        self.assertIn('if [ -e '+f18.ROOT+'/luci_added ]; then rm',erase)
        self.assertNotIn('rm -rf',erase)


@unittest.skipUnless(shutil.which('sh') and os.name=='posix','POSIX test fixture')
class ShellSimulation(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='be65-factory-')
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/'owned_data'
        self.root.mkdir(mode=0o700)
        (self.root/'owner').write_text(f18.OWNER)
        (self.root/'owner').chmod(0o600)
        (self.root/'luci_added').write_text('none')
        (self.root/'luci_added').chmod(0o600)
        self.conf=self.base/'config_luci'
        self.conf.write_text('config simulated; no private data\n')
        self.conf.chmod(0o600)
        self.cron=self.base/'cron_root'
        self.cron.write_text('*/15 * * * * /usr/bin/other-task\n')
        self.cron.chmod(0o600)
        self.state=self.base/'uci_state.tsv'
        self.pending=self.base/'uci_pending.tsv'
        self.bin=self.base/'bin'
        self.bin.mkdir()
        uci=self.bin/'uci'
        uci.write_text(r'''#!/bin/sh
[ "$1" = -q ] && shift
action="$1"; shift
state="$BE65_UCI_STATE"; pending="$BE65_UCI_PENDING"
get_value() {
    k="$1"
    if [ -f "$pending" ]; then
        v=$(awk -F '\t' -v key="$k" '$1==key{v=$2;seen=1}END{if(seen)print v;else exit 1}' "$pending")
        if [ "$?" -eq 0 ]; then
            [ "$v" != __DELETE__ ] || return 1
            printf '%s\n' "$v"; return 0
        fi
    fi
    awk -F '\t' -v key="$k" '$1==key {v=$2;seen=1} END {if(seen) print v;else exit 1}' "$state"
}
case "$action" in
 get) get_value "$1";;
 changes) [ -f "$pending" ] && cat "$pending"; exit 0;;
 set)
   key=${1%%=*}; value=${1#*=}
   [ "$key" != "$1" ] || exit 2
   printf '%s\t%s\n' "$key" "$value" >> "$pending";;
 delete)
   get_value "$1" >/dev/null 2>&1 || exit 1
   printf '%s\t__DELETE__\n' "$1" >> "$pending";;
 revert) rm -f "$pending";;
 commit)
   [ "$BE65_FAIL_COMMIT" != 1 ] || exit 3
   [ -f "$pending" ] || exit 0
   awk -F '\t' 'NR==FNR {mods[$1]=$2;next}
       !($1 in mods) {print}
       END {for(k in mods) if(mods[k]!="__DELETE__")print k "\t" mods[k]}' "$pending" "$state" > "$state.tmp" || exit 5
   mv "$state.tmp" "$state" && rm -f "$pending";;
 *) exit 2;;
esac
''')
        uci.chmod(0o755)
        self.env=os.environ.copy()
        self.env.update(BE65_UCI_STATE=str(self.state),BE65_UCI_PENDING=str(self.pending),
                        PATH=str(self.bin)+':'+os.environ['PATH'])
        self.set_values({})
    def set_values(self,extra):
        s={'luci.main.lang':'zh_cn','luci.languages':'internal',
           'luci.languages.zh_cn':'简体中文', **extra}
        self.state.write_text(''.join(k+'\t'+v+'\n' for k,v in s.items()))
        self.pending.unlink(missing_ok=True)
    def script(self,script):
        return script.replace(f18.ROOT,str(self.root)).replace('/etc/config/luci',str(self.conf)).replace(f18.CRON,str(self.cron))
    def run_script(self,script,*,fail_commit=False):
        env=self.env.copy()
        if fail_commit:env['BE65_FAIL_COMMIT']='1'
        return subprocess.run(['/bin/sh','-c',self.script(script)],env=env,
                              capture_output=True,text=True,timeout=20)
    def read_state(self):return dict(row.split('\t',1) for row in self.state.read_text().splitlines() if '\t' in row)
    def assert_state(self,expected_ru=None,expected_en=None):
        d=self.read_state()
        self.assertEqual(d.get('luci.languages.ru'),expected_ru)
        self.assertEqual(d.get('luci.languages.en'),expected_en)
        self.assertEqual(d['luci.main.lang'],'zh_cn')
        self.assertEqual(d['luci.languages.zh_cn'],'简体中文')
    def prepare(self,mode):
        (self.root/'luci_added').write_text(mode)
        (self.root/'luci_added').chmod(0o600)

    def test_clean_stock_both_added_and_removed(self):
        self.assertEqual(self.run_script(factory.initial_state_command()).stdout,'LANG_MODE=both\n')
        self.prepare('both')
        self.assertEqual(self.run_script(factory.apply_command()).stdout,'LANG_READY\n')
        self.assert_state('Русский','English')
        self.assertEqual(self.run_script(factory.read_only_removal_gate()).stdout,'LANG_SAFE\n')
        self.assertEqual(self.run_script(factory.restore_command()).stdout,'LANG_RESTORED\n')
        self.assert_state()
        self.assertEqual(self.cron.read_text(),'*/15 * * * * /usr/bin/other-task\n')
    def test_factory_preflight_accepts_missing_options_without_writes(self):
        p=embedded.load_approved()
        head=factory.preflight_accept_missing(p.preflight).splitlines()
        # Only the bounded LuCI checks; later stock-template/mount checks are
        # independently pinned by the SHA tests above.
        i=next(i for i,line in enumerate(head) if '/proc/self/mountinfo' in line)
        script='\n'.join(head[:i]+['printf "PRECHECK_OK\\n"'])
        self.assertEqual(self.run_script(script).stdout,'PRECHECK_OK\n')
        self.assert_state()
        self.assertFalse(self.pending.exists())

    def test_factory_preflight_refuses_foreign_language(self):
        self.set_values({'luci.languages.ru':'SomebodyElse'})
        p=embedded.load_approved();head=factory.preflight_accept_missing(p.preflight).splitlines()
        i=next(i for i,line in enumerate(head) if '/proc/self/mountinfo' in line)
        script='\n'.join(head[:i]+['printf "PRECHECK_OK\\n"'])
        self.assertNotEqual(self.run_script(script).returncode,0)
        self.assert_state('SomebodyElse',None)
        self.assertFalse(self.pending.exists())

    def test_existing_ru_and_en_untouched(self):
        self.set_values({'luci.languages.ru':'Русский','luci.languages.en':'English'})
        self.assertEqual(self.run_script(factory.initial_state_command()).stdout,'LANG_MODE=none\n')
        self.prepare('none')
        self.assertEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assertEqual(self.run_script(factory.restore_command()).returncode,0)
        self.assert_state('Русский','English')
    def test_only_missing_ru_removed(self):
        self.set_values({'luci.languages.en':'English'})
        self.assertEqual(self.run_script(factory.initial_state_command()).stdout,'LANG_MODE=ru\n')
        self.prepare('ru');self.assertEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assert_state('Русский','English')
        self.assertEqual(self.run_script(factory.restore_command()).returncode,0)
        self.assert_state(None,'English')
    def test_only_missing_en_removed(self):
        self.set_values({'luci.languages.ru':'Русский'})
        self.assertEqual(self.run_script(factory.initial_state_command()).stdout,'LANG_MODE=en\n')
        self.prepare('en');self.assertEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assertEqual(self.run_script(factory.restore_command()).returncode,0)
        self.assert_state('Русский',None)
    def test_concurrent_change_never_removed(self):
        self.prepare('both')
        self.set_values({'luci.languages.ru':'UserChanged'})
        self.assertNotEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assertNotEqual(self.run_script(factory.restore_command()).returncode,0)
        self.assert_state('UserChanged',None)
    def test_concurrent_addition_after_inventory_refused(self):
        self.prepare('both')
        self.set_values({'luci.languages.ru':'Русский'})
        self.assertNotEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assert_state('Русский',None)
    def test_boot_repairs_missing_owned_entries(self):
        self.prepare('both')
        self.assertEqual(self.run_script(factory.boot_block()).returncode,0)
        self.assert_state('Русский','English')
        self.set_values({}) # simulate volatile /etc restored at reboot
        self.assertEqual(self.run_script(factory.boot_block()).returncode,0)
        self.assert_state('Русский','English')
    def test_boot_wont_set_unowned_key(self):
        self.prepare('ru')
        self.assertNotEqual(self.run_script(factory.boot_block()).returncode,0)
        self.assert_state()
    def test_staged_changes_block_every_write(self):
        self.prepare('both');self.pending.write_text('other.setting\tz\n')
        self.assertNotEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assert_state()
        self.assertEqual(self.pending.read_text(),'other.setting\tz\n')
    def test_commit_failure_reverts_our_staged_changes(self):
        self.prepare('both')
        r=self.run_script(factory.apply_command(),fail_commit=True)
        self.assertNotEqual(r.returncode,0)
        self.assertFalse(self.pending.exists())
        self.assert_state()
    def test_altered_owner_marker_refused(self):
        self.prepare('unknown')
        self.assertNotEqual(self.run_script(factory.apply_command()).returncode,0)
        self.assertNotEqual(self.run_script(factory.restore_command()).returncode,0)
        self.assert_state()

if __name__=='__main__':unittest.main()
