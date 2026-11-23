"""Guarded 0.1.39.78 operations: NO real router or external network."""
import inspect
import shutil
import subprocess
import unittest
from unittest.mock import patch, Mock
from be6500 import ruen_v11_clean_release as clean
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_trial as trial
from be6500 import ruen_v11_state_probe as probe
from be6500 import xmir_safe_cleanup_v78 as xmir
from be6500 import flash_health
from be6500 import gui
from be6500.core import SafetyError


def live(*, language='zh_cn', mode='ours', owner='ours', shared='yes'):
    f={'language':language,'tmpfs':'yes','other_luci_mounts':'no',
       'required_tools':'yes','shared_9ac_mountpoints':shared,'owner':owner}
    f.update({'mount_'+n:mode for n,_,_ in trial.MOUNTS})
    return f


class RemoveTest(unittest.TestCase):
    def test_valid_f19_five_mounts_is_not_foreign(self):
        self.assertEqual(clean._mount_mode(live()),'OWN_FIVE')

    def test_shared_old_path_naming_does_not_override_inode_ownership(self):
        f=live()
        f['mount_wifi']='foreign'
        with self.assertRaises(SafetyError):clean._mount_mode(f)

    def test_unknown_mount_prohibits_every_write(self):
        f=live(mode='multiple')
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(clean.state11,'inspect',return_value=Mock(flags=f)),\
             patch.object(f18,'_run') as remote:
            with self.assertRaises(SafetyError):clean.plan_removal(object())
            remote.assert_not_called()

    def test_non_chinese_prohibits_writes(self):
        f=live(language='other')
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(clean.state11,'inspect',return_value=Mock(flags=f)),\
             patch.object(f18,'_run') as remote:
            with self.assertRaisesRegex(SafetyError,'КИТАЙСКИЙ'):clean.plan_removal(object())
            remote.assert_not_called()

    def test_ready_live(self):
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(clean.state11,'inspect',return_value=Mock(flags=live())),\
             patch.object(clean.factory,'removal_precheck'):
            self.assertEqual(clean.plan_removal(object()),'READY')

    def test_reboot_pending_is_noop(self):
        with patch.object(clean,'plan_removal',return_value='REBOOT_PENDING'),\
             patch.object(f18,'_run') as remote:
            r=clean.uninstall(object());remote.assert_not_called()
        self.assertEqual(r.state,'REBOOT_REQUIRED')

    def test_already_absent_is_noop(self):
        with patch.object(clean,'plan_removal',return_value='ABSENT'),\
             patch.object(f18,'_run') as remote:
            r=clean.uninstall(object());remote.assert_not_called()
        self.assertEqual(r.state,'ALREADY_ABSENT')

    def test_ready_uninstall_does_not_unmount_web_gui(self):
        # Initial state already disabled, one exact cron row remains.
        statuses=[{'directory':'owned','enabled':'absent','cron_line':'present'},
                  {'directory':'owned','enabled':'absent','cron_line':'absent'},
                  {'directory':'absent','enabled':'absent','cron_line':'absent'}]
        with patch.object(clean,'plan_removal',return_value='READY'),\
             patch.object(f18,'_read_status',side_effect=statuses),\
             patch.object(f18,'_run',return_value='OK') as remote,\
             patch.object(f18,'disable') as disable,\
             patch.object(clean.state11,'inspect',return_value=Mock(flags=live())),\
             patch.object(clean.ram_cleanup,'cleanup') as ram_cleanup:
            receipt=clean.uninstall(object())
            disable.assert_not_called();ram_cleanup.assert_not_called()
            actual=[c.args[1] for c in remote.call_args_list]
            self.assertTrue(any('CRON_REMOVED' in c for c in actual))
            self.assertTrue(any('DATA_REMOVED' in c for c in actual))
            self.assertFalse(any('umount ' in c for c in actual))
            self.assertEqual(receipt.state,'REBOOT_REQUIRED')

    def test_interrupted_stage_with_cron_gone_can_resume(self):
        statuses=[{'directory':'owned','enabled':'absent','cron_line':'absent'},
                  {'directory':'owned','enabled':'absent','cron_line':'absent'},
                  {'directory':'absent','enabled':'absent','cron_line':'absent'}]
        with patch.object(clean,'plan_removal',return_value='READY'),\
             patch.object(f18,'_read_status',side_effect=statuses),\
             patch.object(f18,'_run') as remote,\
             patch.object(clean.state11,'inspect',return_value=Mock(flags=live())):
            receipt=clean.uninstall(object())
        self.assertEqual(receipt.state,'REBOOT_REQUIRED')
        self.assertFalse(any('CRON_REMOVED' in c.args[1] for c in remote.call_args_list))

    def test_no_mounts_after_cleanup_reports_complete(self):
        statuses=[{'directory':'owned','enabled':'absent','cron_line':'absent'},
                  {'directory':'owned','enabled':'absent','cron_line':'absent'},
                  {'directory':'absent','enabled':'absent','cron_line':'absent'}]
        with patch.object(clean,'plan_removal',return_value='READY'),\
             patch.object(f18,'_read_status',side_effect=statuses),\
             patch.object(f18,'_run'),\
             patch.object(clean.state11,'inspect',return_value=Mock(flags=live(mode='none',owner='absent',shared='no'))):
            receipt=clean.uninstall(object())
        self.assertEqual(receipt.state,'OWN_LOCALE_REMOVED')

    def test_probe_recognizes_only_two_chinese_codes(self):
        script=probe.command()
        self.assertIn('zh_cn|zh-cn',script)
        self.assertNotIn('zh_tw)',script)


class XmirTest(unittest.TestCase):
    @staticmethod
    def inventory(*, active=False, unknown=False, partial=False, missing=False):
        flags={'mount_luci':'no','mount_xq':'no','cron_lang':'no','boot_lang':'no',
               'firewall_lang_enabled':'yes' if active else 'no','firewall_lang_path':'expected',
               'firewall_lang':'yes'}
        if unknown:flags['firewall_lang_path']='other'
        paths={'lang_script':'absent' if missing else 'file',
               'stage_ru':'absent' if missing or partial else 'file',
               'stage_en':'absent' if missing else 'file'}
        return Mock(flags=tuple(flags.items()),paths=tuple(paths.items()))

    def test_active_never_cleaned(self):
        with patch.object(xmir,'inspect_language_inventory',return_value=self.inventory(active=True)):
            self.assertEqual(xmir.inspect(object()).state,'ACTIVE')

    def test_unknown_conflict_is_not_auto_cleaned(self):
        self.assertEqual(xmir._classify(self.inventory(unknown=True)),'UNKNOWN')
        self.assertEqual(xmir._classify(self.inventory(partial=True)),'UNKNOWN')

    def test_inactive_three_known_files_allowed(self):
        self.assertEqual(xmir._classify(self.inventory()),'INACTIVE_FILES')
        self.assertEqual(xmir._classify(self.inventory(missing=True)),'ABSENT')

    def test_inert_files_without_firewall_hook_do_not_block_install(self):
        report=self.inventory()
        f=dict(report.flags)
        f.update(firewall_lang='no',firewall_lang_enabled='absent',firewall_lang_path='absent')
        report=Mock(flags=tuple(f.items()),paths=report.paths)
        self.assertEqual(xmir._classify(report),'DORMANT')

    def test_no_firewall_or_ssh_modification(self):
        script=xmir.command()
        for bad in ('uci set','uci commit','passwd','touch /etc','rm -rf','rm ',
                    'reboot','mount -o bind','umount','/data/be6500_ssh'):
            self.assertNotIn(bad,script)
        self.assertEqual(script.count('\nmv '),3)
        self.assertEqual(script.count('$(sha256sum '),6)
        self.assertLess(len(script.encode()),8000)
        if shutil.which('sh'):
            result=subprocess.run(['sh','-n'],input=script,text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_no_move_without_classified_inactive(self):
        with patch.object(xmir,'inspect',return_value=xmir.Inspection('ACTIVE')):
            fake=Mock()
            with self.assertRaises(SafetyError):xmir.quarantine(fake)
            fake.run.assert_not_called()

    def test_success_checks_after(self):
        fake=Mock();fake.run.return_value=(0,'QUARANTINED\n','')
        with patch.object(xmir,'inspect',side_effect=[xmir.Inspection('INACTIVE_FILES'),xmir.Inspection('ABSENT')]):
            result=xmir.quarantine(fake)
        self.assertEqual(result.state,'THREE_KNOWN_INACTIVE_FILES_HELD')
        fake.run.assert_called_once()


class GuiAndNandTest(unittest.TestCase):
    def test_root_methods_unchanged_elsewhere(self):
        # The existing fingerprint unit test verifies all 13 F19 handlers.
        self.assertIn('_cleanup_xmir_v78',inspect.getsource(gui.ManagerUI._layout))
        self.assertIn('_continue_install_locale',inspect.getsource(gui.ManagerUI._install_locale))
        self.assertIn('Дополнительно',inspect.getsource(gui.ManagerUI._install_locale))
        self.assertIn('def _delete_locale',inspect.getsource(gui.ManagerUI))
        self.assertIn('ПЕРЕЗАГРУЗИТЕ РОУТЕР',inspect.getsource(gui.ManagerUI._delete_locale))
    def test_nand_report_has_clear_messages(self):
        self.assertIn('Данные разделов и настройки роутера не изменяются.',inspect.getsource(flash_health.FlashHealthReport.lines))
        self.assertNotIn('Ни один раздел не копируется',inspect.getsource(flash_health.FlashHealthReport.lines))

if __name__=='__main__':unittest.main()
