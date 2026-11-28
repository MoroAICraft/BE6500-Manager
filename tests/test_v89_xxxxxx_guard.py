"""v89 narrowly recognises the owner-observed six-X Dropbear gate.

Read-only shell fixtures; no router, SSH, NVRAM or firewall writes.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from be6500 import ssh_persistence as probe
from be6500 import ssh_persist_action as action
from be6500.core import SafetyError


def awk_program() -> str:
    shell = probe.SSH_BOOT_COMMAND
    prefix = "if result=$(LC_ALL=C awk '\n"
    suffix = "\n ' /etc/init.d/dropbear 2>/dev/null); then"
    assert shell.count(prefix) == 1 and shell.count(suffix) == 1
    return shell.split(prefix, 1)[1].split(suffix, 1)[0]


@unittest.skipUnless(os.name == 'posix' and shutil.which('awk') and shutil.which('sh'),
                     'POSIX awk shell fixtures verified on Linux/BusyBox')
class ShellRecognition(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='be6500-v89-x-')
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / 'init.sh'
        self.engines = [('awk',)]
        if shutil.which('busybox'):
            self.engines.append(('busybox', 'awk'))

    def verdict(self, source: str) -> str:
        self.path.write_text(source, encoding='utf-8')
        answers = []
        for engine in self.engines:
            result = subprocess.run([*engine, awk_program(), str(self.path)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, (engine, result.stderr))
            self.assertEqual(result.stderr, '')
            answers.append(result.stdout.strip())
        self.assertEqual(len(set(answers)), 1, answers)
        return answers[0]

    def test_exact_testers_excerpt(self):
        source = '''start_service()
{
    # 稳定版不能打开ssh服务
    flg_ssh=`nvram get ssh_en`
    channel=`/sbin/uci get /usr/share/xiaoqiang/xiaoqiang_version.version.CHANNEL`
    if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ]; then
            return 0
    fi
}
'''
        self.assertEqual(self.verdict(source), 'masked_return')

    def test_single_quoted_and_reversed_or_mask(self):
        source = "if [ \"$channel\" = 'XXXXXX' -o \"$flg_ssh\" != 1 ]; then\n return 0\nfi"
        self.assertEqual(self.verdict(source), 'masked_return')

    def test_mask_inline_return(self):
        source = 'if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then return 0; fi'
        self.assertEqual(self.verdict(source), 'masked_return')

    def test_factory_release_still_separate(self):
        source = 'if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then\n return 0\nfi'
        self.assertEqual(self.verdict(source), 'release_return')

    def test_only_exact_six_x_chars(self):
        for value in ('XXXXX', 'XXXXXXX', 'DEBUG', 'XXXXXY', 'releaseX', '', 'xxxxxx'):
            with self.subTest(value=value):
                source = f'if [ "$flg_ssh" != "1" -o "$channel" = "{value}" ];then\n return 0\nfi'
                self.assertEqual(self.verdict(source), 'not_confirmed')

    def test_other_var_and_and_operator_rejected(self):
        for source in (
            'if [ "$other" != "1" -o "$channel" = "XXXXXX" ];then\n return 0\nfi',
            'if [ "$flg_ssh" != "1" -a "$channel" = "XXXXXX" ];then\n return 0\nfi',
            'if [ "$flg_ssh" = "1" -o "$channel" = "XXXXXX" ];then\n return 0\nfi'):
            self.assertEqual(self.verdict(source), 'not_confirmed')

    def test_missing_return_or_fi_rejected(self):
        for source in (
            'if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then\n return 1\nfi',
            'if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then\n echo x\nfi',
            'if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then\n return 0'):
            self.assertEqual(self.verdict(source), 'not_confirmed')

    def test_no_side_effects_in_masked_block(self):
        source = 'if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then\n rm /etc/config/firewall\n return 0\nfi'
        self.assertEqual(self.verdict(source), 'not_confirmed')

    def test_mixed_guards_refused(self):
        source = ('if [ "$flg_ssh" != "1" -o "$channel" = "release" ];then\n return 0\nfi\n'
                  'if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then\n return 0\nfi')
        self.assertEqual(self.verdict(source), 'not_confirmed')

    def test_nonexecuted_comment_or_echo_rejected(self):
        source = '# if [ "$flg_ssh" != "1" -o "$channel" = "XXXXXX" ];then\n# return 0\n# fi'
        self.assertEqual(self.verdict(source), 'not_confirmed')


class SafeInstallationBranch(unittest.TestCase):
    def boot(self, **changes):
        facts = dict(ssh_en='disabled', init_script='executable', rc_link='present',
                     channel='release', release_guard='masked_return', data_mount='ubi1_rw',
                     firewall_service='linked', target_slot='free', current_host_key='regular')
        facts.update(changes)
        return SimpleNamespace(**facts)

    def test_masked_variant_accepts_only_with_all_other_guards(self):
        with patch.object(action, 'inspect_ssh_boot', return_value=self.boot()), \
             patch.object(action, '_exec_fixed') as exec_fixed:
            self.assertEqual(action.install_persistent_ssh(object()), 'copied')
            self.assertEqual(exec_fixed.call_count, 2)
            self.assertEqual(exec_fixed.call_args_list[0].args[1], action.INSTALL_COMMAND)
            self.assertEqual(exec_fixed.call_args_list[1].args[1], action.VERIFY_COMMAND)

    def test_release_remains_accepted(self):
        with patch.object(action, 'inspect_ssh_boot', return_value=self.boot(release_guard='release_return')), \
             patch.object(action, '_exec_fixed') as exec_fixed:
            self.assertEqual(action.install_persistent_ssh(object()), 'copied')
            self.assertEqual(exec_fixed.call_count, 2)

    def test_other_guards_still_block(self):
        for field, value in (('ssh_en', 'missing'), ('channel', 'debug'), ('data_mount', 'other'),
                             ('firewall_service', 'missing'), ('target_slot', 'occupied'),
                             ('release_guard', 'not_confirmed'), ('init_script', 'absent')):
            with self.subTest(field=field), \
                 patch.object(action, 'inspect_ssh_boot', return_value=self.boot(**{field: value})), \
                 patch.object(action, '_exec_fixed') as exec_fixed:
                with self.assertRaises(SafetyError):
                    action.install_persistent_ssh(object())
                exec_fixed.assert_not_called()

    def test_report_parser_preserves_new_enum(self):
        raw = '\n'.join(['START|1', 'N|disabled', 'D|executable', 'R|present', 'C|release',
                         'G|not_observed', 'H|masked_return', 'P|ubi1_rw', 'F|linked',
                         'B|free', 'K|regular', 'END|1']) + '\n'
        report = probe.parse_ssh_boot(raw)
        self.assertEqual(report.release_guard, 'masked_return')
        self.assertTrue(any('XXXXXX' in item for item in report.lines()))

    def test_probe_does_not_read_full_init_contents_or_write_nvram(self):
        script = probe.SSH_BOOT_COMMAND
        self.assertNotIn('cat /etc/init.d/dropbear', script)
        self.assertNotIn('nvram set', script)
        self.assertNotIn('nvram commit', script)
        self.assertNotIn('uci set', script)
        self.assertNotIn('uci commit', script)

if __name__ == '__main__':
    unittest.main()
