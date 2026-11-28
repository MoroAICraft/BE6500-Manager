"""Regression tests for the two field-reported blockers in 0.1.39.81 RC.

Simulated SSH observations and temporary shell fixtures only. Never connect to
or write any router, real crontab, /data or NVRAM. BusyBox scripts checked on
POSIX; Windows build explicitly skips shell fixture tests.
"""
from __future__ import annotations
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, call

from be6500.core import SafetyError
from be6500 import ssh_persist_action as ssh
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_clean_release as cleanup


DEFAULT_BOOT = {
    'ssh_en':'disabled', 'init_script':'executable', 'rc_link':'present',
    'channel':'release','release_guard':'release_return','data_mount':'ubi1_rw',
    'firewall_service':'linked','target_slot':'free','current_host_key':'regular',
}


class TemporarySSHDoesNotRequireNVRAMWrite(unittest.TestCase):
    def install_with(self, **changes):
        facts = DEFAULT_BOOT | changes
        with patch.object(ssh,'inspect_ssh_boot',return_value=SimpleNamespace(**facts)), \
             patch.object(ssh,'_exec_fixed') as execute:
            ssh.install_persistent_ssh(object())
            self.assertEqual(execute.call_count,2)
            self.assertEqual(execute.call_args_list[0].args[1],ssh.INSTALL_COMMAND)
            self.assertEqual(execute.call_args_list[1].args[1],ssh.VERIFY_COMMAND)

    def refuse_with(self, phrase, **changes):
        with patch.object(ssh,'inspect_ssh_boot',return_value=SimpleNamespace(**(DEFAULT_BOOT|changes))), \
             patch.object(ssh,'_exec_fixed') as execute:
            with self.assertRaisesRegex(SafetyError,phrase):
                ssh.install_persistent_ssh(object())
            execute.assert_not_called()

    def test_temporary_activation_ssh_en_zero_is_accepted(self):
        self.install_with(ssh_en='disabled')

    def test_legacy_enabled_flag_is_also_accepted(self):
        self.install_with(ssh_en='enabled')

    def test_missing_or_opaque_nvram_flag_is_not_assumed_safe(self):
        for state in ('missing','other','unavailable'):
            with self.subTest(state=state):
                self.refuse_with('ssh_en',ssh_en=state)

    def test_all_other_existing_boot_guards_remain_mandatory(self):
        failures = {
            'init_script':'not_executable',
            'rc_link':'absent',
            'channel':'debug',
            'release_guard':'not_confirmed',
            'data_mount':'other',
            'firewall_service':'missing',
            'target_slot':'occupied',
        }
        for field,value in failures.items():
            with self.subTest(field=field):
                self.refuse_with(field,**{field:value})

    def test_foreign_or_unknown_key_type_stays_blocked(self):
        for key in ('link','other','unavailable'):
            with self.subTest(key=key):
                self.refuse_with('тип штатного RSA-ключа',current_host_key=key)

    def test_ssh_install_has_no_nvram_write(self):
        self.assertNotIn('nvram set',ssh.INSTALL_COMMAND)
        self.assertNotIn('nvram commit',ssh.INSTALL_COMMAND)
        self.assertNotIn('nvram set',ssh.BOOT_SCRIPT)
        self.assertNotIn('nvram commit',ssh.BOOT_SCRIPT)
        self.assertIn('uci commit firewall',ssh.INSTALL_COMMAND)
        self.assertIn('firewall.be6500_ssh',ssh.INSTALL_COMMAND)
        self.assertIn('pidof dropbear',ssh.BOOT_SCRIPT)
        self.assertIn('/usr/sbin/dropbear -r "$KEY" -p 22',ssh.BOOT_SCRIPT)

    def test_ssh_boot_script_and_install_command_not_rewritten(self):
        from hashlib import sha256
        # Contents checked against SHA-256 of the 0.1.39.81 release during
        # build, not a circular "same as current" check (file written below).
        path=Path(__file__).parent/'v81_ssh_write_fingerprints.txt'
        expected=dict(line.split() for line in path.read_text('ascii').splitlines())
        for name in ('BOOT_SCRIPT','INSTALL_COMMAND','UNINSTALL_COMMAND','VERIFY_COMMAND'):
            self.assertEqual(sha256(getattr(ssh,name).encode('utf-8')).hexdigest(),expected[name])


@unittest.skipUnless(os.name=='posix' and shutil.which('sh'), 'POSIX shell tests validated on Linux')
class CronRootModesFixture(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='be6500-v82-cron-')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.crond=self.root/'etc'/'crontabs';self.crond.mkdir(parents=True)
        self.cron=self.crond/'root';self.cron.write_text('0 0 * * * /bin/true\n',encoding='ascii')
        self.own=self.root/'data'/'be6500_ruen_v11_manager'
        self.stage=self.own.with_name(self.own.name+'.pending')
        # Initial preflight requires the owned manager directory to be absent.
        # Activation fixture creates a valid committed folder explicitly.
        self.map=[(f18.STAGE,'__STAGE__'),(f18.ROOT,'__ROOT__'),
                  (f18.TMP_CRON,'__TMP__'),(f18.CRON,'__CRON__'),
                  ('/etc/crontabs','__CROND__')]

    def rewrite(self,command):
        for original,tag in self.map:command=command.replace(original,tag)
        for tag,path in [('__STAGE__',self.stage),('__ROOT__',self.own),
                         ('__TMP__',self.crond/'.be65.tmp'),('__CRON__',self.cron),
                         ('__CROND__',self.crond)]:command=command.replace(tag,str(path))
        return command

    def run_command(self,cmd):
        return subprocess.run(['/bin/sh','-c',self.rewrite(cmd)],capture_output=True,text=True,timeout=10)

    def setup_owned_activation(self):
        self.own.mkdir(parents=True)
        (self.own/'owner').write_text(f18.OWNER,encoding='ascii')
        (self.own/'enabled').write_text('ENABLED\n',encoding='ascii')
        self.own.chmod(0o700)

    def test_accepts_safe_variations_not_only_600_640_644(self):
        for mode in (0o400,0o440,0o444,0o600,0o640,0o644,0o700,0o744,0o755):
            with self.subTest(mode=oct(mode)):
                self.cron.chmod(mode)
                report=self.run_command(f18._cron_probe())
                self.assertEqual(report.returncode,0,report.stderr)
                self.assertEqual(report.stdout,'READY\n')

    def test_rejects_group_and_world_write(self):
        for mode in (0o220,0o600 & ~0o400,0o660,0o664,0o666,0o777):
            with self.subTest(mode=oct(mode)):
                self.cron.chmod(mode)
                p=self.run_command(f18._cron_probe())
                self.assertEqual(p.returncode,15,(p.stdout,p.stderr))
                self.assertNotIn('READY',p.stdout)

    def test_rejects_symlink_in_cron_path(self):
        other=self.crond/'target';self.cron.rename(other)
        self.cron.symlink_to(other)
        p=self.run_command(f18._cron_probe())
        self.assertNotEqual(p.returncode,0)

    def test_rejects_hardlinked_root_crontab(self):
        self.cron.chmod(0o640)
        os.link(self.cron,self.crond/'other_link')
        p=self.run_command(f18._cron_probe())
        self.assertEqual(p.returncode,15)

    def test_rejects_nonroot_owner(self):
        if os.geteuid()!=0:self.skipTest('chown requires root on fixture only')
        self.cron.chmod(0o640)
        os.chown(self.cron,65534,65534)
        p=self.run_command(f18._cron_probe())
        self.assertEqual(p.returncode,15)

    def test_activation_preserves_existing_cron_and_original_mode(self):
        self.setup_owned_activation()
        self.cron.chmod(0o744)
        proc=self.run_command(f18._cron_activate())
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(proc.stdout,'INSTALLED\n')
        contents=self.cron.read_text()
        self.assertIn('0 0 * * * /bin/true\n',contents)
        self.assertIn(self.rewrite(f18.LINE),contents)
        self.assertEqual(self.cron.stat().st_mode & 0o777,0o744)
        self.assertEqual((self.own/'cron_before').read_text(),'0 0 * * * /bin/true\n')

    def test_install_and_remove_roundtrip_preserves_unrelated_task_and_mode(self):
        # Nothing in /etc/crontabs or /data is touched; all paths rewritten to
        # this disposable tmp directory, including the backup and owned cron.
        self.setup_owned_activation()
        self.cron.chmod(0o744)
        before=self.cron.read_text()
        install=self.run_command(f18._cron_activate())
        self.assertEqual(install.returncode,0,(install.stdout,install.stderr))
        self.assertEqual(self.cron.read_text().count(self.rewrite(f18.LINE)),1)
        (self.own/'enabled').rename(self.own/'disabled')
        remove=self.run_command(cleanup._cron_remove_command())
        self.assertEqual(remove.returncode,0,(remove.stdout,remove.stderr))
        after=self.cron.read_text()
        self.assertTrue(after.startswith(before), (before,after))
        self.assertNotIn(self.rewrite(f18.LINE),after)
        # Legacy F18 appends one extra blank separator before its cron entry;
        # removing only its own entry must not delete any other user line.
        self.assertEqual(after, before+'\n')
        self.assertEqual(self.cron.stat().st_mode & 0o777,0o744)
        self.assertEqual((self.own/'cron_before').read_text(),before)

    def test_activation_rejects_unsafe_change_after_preflight(self):
        self.cron.chmod(0o644)
        self.assertEqual(self.run_command(f18._cron_probe()).returncode,0)
        self.setup_owned_activation()
        self.cron.chmod(0o666)
        p=self.run_command(f18._cron_activate())
        self.assertNotEqual(p.returncode,0)
        self.assertFalse((self.own/'cron_before').exists())
        self.assertEqual(self.cron.read_text(),'0 0 * * * /bin/true\n')

    def test_uninstall_guard_matches_install_guard(self):
        self.assertEqual(cleanup.f18._cron_mode_guard('m',20),f18._cron_mode_guard('m',20))
        self.assertIn(f18._cron_mode_guard('m',20),cleanup._cron_remove_command())

    def test_rejects_symlinked_crontabs_directory(self):
        original=self.crond
        other=self.root/'alternative_crontabs'
        original.rename(other)
        original.symlink_to(other)
        self.assertNotEqual(self.run_command(f18._cron_probe()).returncode,0)
        self.setup_owned_activation()
        self.assertNotEqual(self.run_command(f18._cron_activate()).returncode,0)


class CronGuardAndReporting(unittest.TestCase):
    def test_all_3_guards_share_same_policy(self):
        self.assertIn(f18._cron_mode_guard('m',15),f18._cron_probe())
        self.assertIn(f18._cron_mode_guard('m',19),f18._cron_activate())
        self.assertIn(f18._cron_mode_guard('m',20),cleanup._cron_remove_command())

    def test_no_broadening_to_foreign_cron_jobs(self):
        s=f18._cron_activate()
        self.assertIn('sha256sum',s)
        self.assertIn('grep -F -x -c',s)
        self.assertIn('cp -p',s)
        self.assertIn('mv '+f18.TMP_CRON,s)
        self.assertNotIn('rm -rf',s)
        self.assertNotIn('sed -i',s)

    def test_cron_error_provides_actionable_metadata_check(self):
        m=SimpleNamespace(run=lambda *a,**kw:(15,'',''))
        with self.assertRaisesRegex(SafetyError,'stat -c'):
            f18._run(m,f18._cron_probe(),'READY\n','cron_preflight')

    @unittest.skipUnless(shutil.which('sh'),'POSIX sh syntax validated on Linux')
    def test_all_modified_shell_scripts_syntax(self):
        for script in (f18._cron_probe(),f18._cron_activate(),cleanup._cron_remove_command()):
            p=subprocess.run(['sh','-n'],input=script,text=True,capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr)


if __name__=='__main__':unittest.main()
