"""Offline-only safety regression tests for the public v11 resource. No router I/O."""
import hashlib
import inspect
import subprocess
import unittest
from unittest.mock import patch,Mock

from be6500 import embedded_ruen_v11 as embedded
from be6500 import embedded_ruen_v11_blob as blob
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_trial as trial
from be6500 import gui
from be6500.core import SafetyError


class EmbeddedV11(unittest.TestCase):
    def test_no_external_path_needed(self):
        self.assertEqual(len(inspect.signature(embedded.install).parameters),1)
        self.assertNotIn('askopenfilename', inspect.getsource(gui.ManagerUI._continue_install_locale))

    def test_exact_nine_and_f19_script(self):
        p=embedded.load_approved()
        self.assertEqual(set(p.files),set(trial.UPLOAD))
        self.assertEqual(p.digest, '447fd755a94b4bd6499320881792fadfe94eaef83a4f64cd9689946a8acdad17')
        self.assertEqual(p.startup.count(b'mount -o bind'),5)
        self.assertTrue(len(p.preflight)>1500)
        for raw in p.files.values():self.assertTrue(raw)

    def test_source_script_has_no_legacy_private_config_dependencies(self):
        p=embedded.load_approved()
        script=p.startup.decode()
        for private in ('be6500-xmir9z-hold','/etc/crontabs/patches/',
                        'firewall.be6500_ssh','auto_lang_patch.path'):
            self.assertNotIn(private,script)
        for required in ('/proc/self/mountinfo','luci.languages.ru','luci.languages.en',
                         '/etc/config/luci','/usr/lib/lua/luci/view/web/index.htm'):
            self.assertIn(required,script)
        # Original private project and config files never bundled as resources.
        from pathlib import Path
        parent=Path(__file__).resolve().parents[1]
        self.assertFalse((parent/'localization_payload').exists())
        self.assertFalse((parent/'BE6500_RN02_RUEN_PROJECT.zip').exists())

    def test_tampered_bundle_refused_offline(self):
        with patch.object(blob,'BUNDLE_SHA256','0'*64):
            with self.assertRaises(SafetyError):embedded.load_approved()

    def test_no_remote_access_on_tampered_resource(self):
        session=Mock()
        with patch.object(blob,'BUNDLE_SHA256','0'*64):
            with self.assertRaises(SafetyError):embedded.install(session)
        session.run.assert_not_called()

    def test_no_write_when_stock_preflight_refused(self):
        session=Mock()
        live={'owner':'absent','other_luci_mounts':'no','required_tools':'yes','tmpfs':'yes'}
        live.update({'mount_'+x:'none' for x,_,_ in trial.MOUNTS})
        with patch.object(f18,'_read_status',return_value={'directory':'absent','enabled':'absent','cron_line':'absent'}),\
             patch.object(embedded.state11,'inspect',return_value=Mock(flags=live)),\
             patch.object(f18,'_run',side_effect=SafetyError('variant')) as remote,\
             patch.object(f18,'_stage_init') as staging,\
             patch.object(f18,'_stream') as stream:
            with self.assertRaisesRegex(SafetyError,'исходные веб-шаблоны'):
                embedded.install(session)
        self.assertEqual(remote.call_count,1)
        staging.assert_not_called()
        stream.assert_not_called()

    def test_no_write_if_locale_already_managed(self):
        session=Mock()
        with patch.object(f18,'_read_status',return_value={'directory':'owned','enabled':'yes','cron_line':'present'}),\
             patch.object(f18,'_run') as remote:
            with self.assertRaisesRegex(SafetyError,'установлена'):
                embedded.install(session)
        remote.assert_not_called()

    def test_startup_script_posix_shell_syntax(self):
        import shutil
        if shutil.which('sh') is None: self.skipTest('POSIX sh not available on native Windows')
        p=embedded.load_approved()
        result=subprocess.run(['sh','-n'],input=p.startup,capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr.decode('utf8','replace'))

    def test_remote_shell_preflight_syntax(self):
        import shutil
        if shutil.which('sh') is None: self.skipTest('POSIX sh not available on native Windows')
        p=embedded.load_approved()
        result=subprocess.run(['sh','-n'],input=p.preflight.encode(),capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr.decode('utf8','replace'))


if __name__=='__main__':unittest.main()
