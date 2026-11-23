"""Safety and packaging checks for clean portable build; does NOT touch routers."""
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock
from be6500 import ruen_v11_clean_release as final
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_boot_repair_f19 as f19
from be6500 import ruen_v11_trial as trial
from be6500.core import SafetyError

ROOT=pathlib.Path(__file__).resolve().parents[1]

class CleanFinalTests(unittest.TestCase):
    def test_new_install_is_f19(self):
        self.assertEqual(final._corrected,final.install.__globals__['_corrected'])
        self.assertIn('repaired_script',final._corrected.__code__.co_names)
        import inspect
        self.assertIn('build_startup=_corrected',inspect.getsource(final.install))
        self.assertIn('else startup_script',inspect.getsource(f18.install))
    def test_known_protocol(self):
        self.assertIn('RN02',final.Receipt('X').text())
        self.assertIn('router_reboot=NO',final.Receipt('X').text())
    def test_uninstall_refuses_unowned_before_any_write(self):
        with patch.object(f18,'_read_status',return_value={'directory':'foreign','enabled':'absent','cron_line':'absent'}),\
             patch.object(f18,'_run') as remote:
            with self.assertRaises(SafetyError):final.uninstall(object())
            remote.assert_not_called()
    def test_uninstall_refuses_other_language_before_any_write(self):
        wrong={'language':'en','tmpfs':'yes','required_tools':'yes','other_luci_mounts':'no',
               'shared_9ac_mountpoints':'no','owner':'ours'}
        wrong.update({'mount_'+n:'ours' for n,_,_ in trial.MOUNTS})
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(final.state11,'inspect',return_value=Mock(flags=wrong)),\
             patch.object(f18,'_run') as remote:
            with self.assertRaises(SafetyError):final.uninstall(object())
            remote.assert_not_called()
    def test_uninstall_refuses_partial_mount_before_any_write(self):
        wrong={'language':'zh_cn','tmpfs':'yes','required_tools':'yes','other_luci_mounts':'no',
               'shared_9ac_mountpoints':'no','owner':'ours'}
        wrong.update({'mount_'+n:('none' if n=='wifi' else 'ours') for n,_,_ in trial.MOUNTS})
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(final.state11,'inspect',return_value=Mock(flags=wrong)),\
             patch.object(f18,'_run') as remote:
            with self.assertRaises(SafetyError):final.uninstall(object())
            remote.assert_not_called()
    def test_shell_syntax(self):
        # Target shell is BusyBox/POSIX on the router, NOT Windows cmd/PowerShell.
        # This integration test is mandatory in the Linux release validation;
        # on Windows it is explicitly skipped instead of crashing the EXE build.
        if os.name == 'nt' or shutil.which('sh') is None:
            self.skipTest('POSIX sh unavailable on Windows; validated on Linux')
        for f in (final._cron_remove_command,final._unmount_command,final._erase_owned_data_command):
            s=f()
            self.assertLess(len(s.encode()),8500)
            result=subprocess.run(['sh','-n'],input=s,text=True,capture_output=True)
            self.assertEqual(result.returncode,0,(f.__name__,result.stderr))
    def test_no_stock_writes_in_cleanup(self):
        content='\n'.join((final._cron_remove_command(), final._unmount_command(),final._erase_owned_data_command()))
        for bad in ('nandwrite','flash_erase','ubiformat','fw_setenv','mtd write', 'uci set', 'uci commit',
                    'touch /etc/config', 'rm -rf', 'dd if=','dd of=', 'reboot', 'passwd',
                    'rm /usr/lib/lua', 'rm -r /etc', 'umount /data'):
            self.assertNotIn(bad,content)
        for n, dest, _ in trial.MOUNTS:
            self.assertIn('umount '+dest,content)
    def test_no_broad_wildcard_removal(self):
        c=final._erase_owned_data_command()
        for line in c.splitlines():
            if line.startswith('rm '):
                self.assertNotIn('*',line)
        self.assertIn('rmdir '+f18.ROOT,c)
    def test_only_exact_cron_entry_removed(self):
        c=final._cron_remove_command()
        self.assertIn('awk -v target=',c)
        self.assertIn("'$0 != target {print}'",c)
        self.assertNotIn('sed -i',c)
        self.assertIn('sha256sum',c)
    def test_no_private_archive_bundled(self):
        self.assertFalse((ROOT/'localization_payload').exists())
        for p in ROOT.rglob('*'):
            self.assertNotIn(p.suffix.lower(),{'.dpapi','.pfx','.p12','.key','.ppk','.log'})
    def test_legacy_ui_not_public(self):
        import inspect
        from be6500.gui import ManagerUI
        s=inspect.getsource(ManagerUI._layout)
        self.assertEqual(s.count("text=_t(self, 'Установить локализацию')"),1)
        self.assertEqual(s.count("text=_t(self, 'Удалить локализацию')"),1)
        self.assertNotIn('self.btn_ruen_persist_status',s)
        self.assertNotIn('self.btn_ruen_persist_enable',s)
        self.assertNotIn('Запомнить пароль и SN на 24 часа',s)
        self.assertNotIn('Подставить сохранённые данные',s)
        self.assertNotIn('Очистить сохранённые данные',s)
    def test_install_refuses_if_present(self):
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(f18,'install') as install:
            with self.assertRaises(SafetyError): final.install(object(),'private.zip')
            install.assert_not_called()
    def test_new_install_factory_is_passed(self):
        fake=Mock(status={'directory':'owned','enabled':'yes','cron_line':'present'})
        session=Mock()
        session.run.return_value=(0,'','')
        with patch.object(f18,'_read_status',return_value={'directory':'absent','enabled':'absent','cron_line':'absent'}),\
             patch.object(f18,'install',return_value=fake) as install,\
             patch.object(final.state11,'inspect',return_value=Mock(flags={'owner':'ours','other_luci_mounts':'no',**{'mount_'+n:'ours' for n,_,_ in trial.MOUNTS}})):
            r=final.install(session,'private.zip')
            self.assertEqual(r.state,'INSTALLED_F19_AND_FIVE_MOUNTS_ACTIVE')
            self.assertIs(install.call_args.kwargs['build_startup'],final._corrected)

@unittest.skipUnless(os.name != 'nt' and pathlib.Path('/bin/sh').is_file(),
                     'POSIX /bin/sh unavailable; all fixture cases validated on Linux')
class SafeFixture(unittest.TestCase):
    """Run rewritten fixed shell against an artificial disposable fixture, not system paths."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='be6500-fixture-')
        self.addCleanup(self.tmp.cleanup)
        self.p=pathlib.Path(self.tmp.name)
        self.data=self.p/'data';self.data.mkdir()
        self.owned=self.data/'be6500_ruen_v11_manager';self.owned.mkdir(mode=0o700)
        self.payload=self.owned/'payload';self.payload.mkdir(mode=0o700)
        self.crond=self.p/'crontabs';self.crond.mkdir()
        self.cron=self.crond/'root';self.cron.write_text('5 5 * * * /bin/true\n# keep me\n'+self.rewrite(f18.LINE)+'\n',encoding='utf-8')
        self.cron.chmod(0o600)
        (self.owned/'owner').write_text(f18.OWNER)
        (self.owned/'owner').chmod(0o600)
        for n in ('disabled','start.sh','cron_before'):
            (self.owned/n).write_text('hello')
            (self.owned/n).chmod(0o600)
        for k in trial.UPLOAD:
            (self.payload/(k+'.bin')).write_bytes(k.encode())
    def rewrite(self, command):
        # Map fixed paths through placeholders; never accidentally rewrite the
        # temporary destination path a second time.
        for needle,token in [(f18.STAGE,'__STAGE__'),(f18.ROOT,'__OWN__'),
                             (f18.TMP_CRON,'__CTMP__'),(f18.CRON,'__CRON__'),
                             ('/etc/crontabs','__CDIR__'),('/data','__DATA__')]:
            command=command.replace(needle,token)
        for token, dest in [('__STAGE__',self.data/'stage'),('__OWN__',self.owned),
                            ('__CTMP__',self.crond/'.temp'),('__CRON__',self.cron),
                            ('__CDIR__',self.crond),('__DATA__',self.data)]:
            command=command.replace(token,str(dest))
        return command
    def run_shell(self,script):
        proc=subprocess.run(['/bin/sh','-c',self.rewrite(script)],capture_output=True,text=True)
        return proc
    def test_remove_cron_preserves_other_tasks(self):
        result=self.run_shell(final._cron_remove_command())
        self.assertEqual(result.returncode,0,result.stderr)
        out=self.cron.read_text()
        self.assertEqual(out, '5 5 * * * /bin/true\n# keep me\n')
        self.assertIn('CRON_REMOVED',result.stdout)
    def test_remove_cron_refuses_duplicate(self):
        self.cron.write_text(self.rewrite(f18.LINE)+'\n'+self.rewrite(f18.LINE)+'\n')
        result=self.run_shell(final._cron_remove_command())
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(self.cron.read_text(),self.rewrite(f18.LINE)+'\n'+self.rewrite(f18.LINE)+'\n')
    def test_remove_cron_refuses_concurrent_temp(self):
        (self.crond/'.temp').write_text('other')
        result=self.run_shell(final._cron_remove_command())
        self.assertNotEqual(result.returncode,0)
    def test_erase_owned_data_with_no_mounts(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        result=self.run_shell(final._erase_owned_data_command())
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(self.owned.exists())
        self.assertTrue(self.data.exists())
    def test_erase_f19_backup_is_removed(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        backup=self.owned/'start.f18.original'
        backup.write_text('F19 owns this saved script')
        backup.chmod(0o600)
        result=self.run_shell(final._erase_owned_data_command())
        self.assertEqual(result.returncode,0,(result.stderr,result.stdout))
        self.assertFalse(backup.exists())
        self.assertFalse(self.owned.exists())
    def test_erase_f19_unknown_backup_symlink_refused(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        backup=self.owned/'start.f18.original'
        backup.symlink_to(self.p/'unrelated')
        result=self.run_shell(final._erase_owned_data_command())
        self.assertNotEqual(result.returncode,0)
        self.assertTrue((self.owned/'payload'/'ru.bin').exists())
    def test_cronfree_initial_install_can_be_disabled_safely(self):
        # Failed first install: owner directory committed, cron not yet added.
        (self.owned/'disabled').unlink()
        (self.owned/'enabled').write_text('ENABLED\n')
        (self.owned/'enabled').chmod(0o600)
        self.cron.write_text('5 5 * * * /bin/true\n')
        result=self.run_shell(final._disable_initial_install_without_cron())
        self.assertEqual(result.returncode,0,(result.stderr,result.stdout))
        self.assertTrue((self.owned/'disabled').exists())
        self.assertFalse((self.owned/'enabled').exists())
        self.assertEqual(self.cron.read_text(),'5 5 * * * /bin/true\n')

    def test_erase_new_owner_language_marker(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        marker=self.owned/'luci_added'
        marker.write_text('both')
        marker.chmod(0o600)
        result=self.run_shell(final._erase_owned_data_command())
        self.assertEqual(result.returncode,0,(result.stderr,result.stdout))
        self.assertFalse(self.owned.exists())

    def test_erase_rejects_tampered_language_marker(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        marker=self.owned/'luci_added'
        marker.write_text('stranger')
        marker.chmod(0o600)
        result=self.run_shell(final._erase_owned_data_command())
        self.assertNotEqual(result.returncode,0)
        self.assertTrue((self.payload/'ru.bin').exists())

    def test_erase_refuses_unknown_file(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        (self.owned/'something_else').write_text('private')
        result=self.run_shell(final._erase_owned_data_command())
        self.assertNotEqual(result.returncode,0)
        self.assertTrue((self.owned/'something_else').exists())
        self.assertTrue((self.owned/'payload'/'ru.bin').exists())
    def test_erase_refuses_missing_payload_without_removing_any(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        (self.payload/'ru.bin').unlink()
        result=self.run_shell(final._erase_owned_data_command())
        self.assertNotEqual(result.returncode,0)
        self.assertTrue((self.payload/'en.bin').exists())
    def test_erase_refuses_foreign_owner(self):
        self.cron.write_text('5 5 * * * /bin/true\n')
        (self.owned/'owner').write_text('NOT_OURS')
        result=self.run_shell(final._erase_owned_data_command())
        self.assertNotEqual(result.returncode,0)
        self.assertTrue(self.owned.exists())

if __name__=='__main__':unittest.main()
