"""v88 regression: detect only equivalent stock Dropbear release/ssh_en guards.

No network, router, NVRAM, firewall, SSH host keys or permanent files.
On Windows POSIX-awk fixtures are skipped; they are run on Linux/BusyBox.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from be6500 import embedded_ruen_v11 as bundled
from be6500 import ssh_persist_action as action
from be6500 import ssh_persistence as probe

ROOT = Path(__file__).resolve().parents[1]
BASE_SSH_ACTION_SHA = '5219550cd6b477434e6b5702af895615e434ea559dd453cf94933b99cc062e5b'
BASE_GUI_SHA = '89a4620773c5f3a177f6ef3e903b2954fc5df04624ada8ebd3c1ed2e492e1024'
BASE_KEYGEN_SHA = '6d9a78f739f3d9772415edca0813073a16f2adf9bbac760b9cbf63ffeee7ee1d'


def awk_program() -> str:
    shell = probe.SSH_BOOT_COMMAND
    prefix = "if result=$(LC_ALL=C awk '\n"
    suffix = "\n ' /etc/init.d/dropbear 2>/dev/null); then"
    assert shell.count(prefix) == 1 and shell.count(suffix) == 1
    return shell.split(prefix, 1)[1].split(suffix, 1)[0]


class SourceIntegrity(unittest.TestCase):
    def test_persistent_ssh_write_paths_unchanged(self):
        expected = dict(x.split() for x in
                        (ROOT / 'tests/v81_ssh_write_fingerprints.txt').read_text('ascii').splitlines())
        for name in ('BOOT_SCRIPT', 'INSTALL_COMMAND', 'UNINSTALL_COMMAND', 'VERIFY_COMMAND'):
            with self.subTest(name=name):
                sha = hashlib.sha256(getattr(action, name).encode('utf-8')).hexdigest()
                self.assertEqual(sha, expected[name])

    def test_all_other_sensitive_source_files_unchanged(self):
        for path, digest in (
            ('be6500/ssh_persist_action.py', BASE_SSH_ACTION_SHA),
            ('be6500/gui.py', BASE_GUI_SHA),
            ('be6500/ssh_key_generation_v83.py', BASE_KEYGEN_SHA),
        ):
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest)

    def test_bundled_ruen_and_f19_unchanged(self):
        from be6500 import ruen_v11_trial as trial
        pack = bundled.load_approved()
        self.assertEqual(set(pack.files), set(trial.UPLOAD))
        self.assertEqual(pack.startup.count(b'mount -o bind'), 5)
        self.assertEqual(pack.digest, bundled.APPROVED_V87_TEXT_DIGEST)

    def test_never_returns_or_logs_router_script(self):
        script = probe.SSH_BOOT_COMMAND
        self.assertIn('if ((verified || legacy_found) && masked_found)', script)
        self.assertIn('else if (verified || legacy_found) print "release_return"', script)
        self.assertNotIn('cat /etc/init.d/dropbear', script)
        self.assertNotIn('sed -n /etc/init.d/dropbear', script)
        self.assertIn("'H|%s\\n'", script)
        self.assertIn('if [ ! -r /etc/init.d/dropbear ]; then', script)


@unittest.skipUnless(os.name == 'posix' and shutil.which('awk') and shutil.which('sh'),
                     'POSIX awk and sh are required; Linux/BusyBox fixture tests')
class StaticReleaseGuardOnRealAwk(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix='be6500-v88-guard-')
        self.addCleanup(t.cleanup)
        self.path = Path(t.name) / 'fake_dropbear_init'
        self.awk = awk_program()
        self.engines = [('awk',)]
        if shutil.which('busybox'):
            self.engines.append(('busybox', 'awk'))

    def run_guard(self, source: str) -> str:
        self.path.write_text(source, encoding='utf-8')
        results = []
        for engine in self.engines:
            p = subprocess.run([*engine, self.awk, str(self.path)],
                               capture_output=True, text=True, timeout=6)
            self.assertEqual(p.returncode, 0, (engine, p.stderr))
            self.assertEqual(p.stderr, '')
            self.assertIn(p.stdout, ('release_return\n', 'not_confirmed\n'))
            results.append(p.stdout.strip())
        self.assertEqual(len(set(results)), 1, results)
        return results[0]

    def test_existing_exact_guard_remains_accepted(self):
        s = '''  if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then
             return 0
           fi
'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_legacy_with_diagnostic_line_keeps_old_behavior(self):
        s = '''if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then
            logger -t dropbear "disabled"
            return 0
          fi
'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_compact_then_inline_return_and_fi(self):
        s = '''if [ "$flg_ssh" != "1" -o "$channel" = "release" ];then return 0; fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_reversed_or_operands_and_literal_quote_variants(self):
        s = '''if [ "$channel" = release -o "$flg_ssh" != 1 ]; then
            return 0;
          fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_single_quoted_constants_are_equivalent(self):
        s = "if [ \"$flg_ssh\" != '1' -o \"$channel\" = 'release' ];then\n  return 0\nfi"
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_braced_variables_are_equivalent(self):
        s = 'if [ "${flg_ssh}" != "1" -o "${channel}" = "release" ];then\n return 0\nfi'
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_split_then_on_separate_line(self):
        s = '''if [ "$flg_ssh" != "1" -o "$channel" = "release" ]
          then
          return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_wrapped_condition_and_blank_comments(self):
        s = '''if [ "$flg_ssh" != "1" \\
           -o "$channel" = "release" ]; then
          # blank comments are permitted
          
          # another explanatory comment
          return 0
          fi'''
        # This is an exact POSIX continuation of the approved condition.
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_posix_split_test_operator(self):
        s = '''if [ "$flg_ssh" != 1 ] || [ "$channel" = release ]; then
          return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_reverse_split_test_operator(self):
        s = '''if [ "$channel" = "release" ] || [ "$flg_ssh" != "1" ];then
           return 0; fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_test_builtin_equivalent(self):
        s = '''if test "$flg_ssh" != 1 -o "$channel" = "release"; then
           return 0
           fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_comments_are_not_executable_guards(self):
        s = '''# if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then
             # return 0
             # fi'''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_and_is_not_equivalent(self):
        s = '''if [ "$flg_ssh" != "1" -a "$channel" = "release" ]; then
          return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_changed_variable_is_not_equivalent(self):
        s = '''if [ "$flg_ssh" != "1" -o "$other" = "release" ];then
          return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_return_one_not_accepted(self):
        s = '''if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then
          return 1
          fi'''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_return_zero_outside_guard_not_accepted(self):
        s = '''if [ "$flg_ssh" != "1" -o "$channel" = "release" ];then
          echo no
          fi
          return 0'''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_alternative_unverified_side_effect_blocked(self):
        s = '''if [ "$channel" = "release" -o "$flg_ssh" != 1 ]; then
            rm /etc/config/firewall
            return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_guard_marker_in_nonexecuted_print_not_accepted(self):
        s = '''printf 'if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then'
             echo 'return 0' '''
        self.assertEqual(self.run_guard(s), 'not_confirmed')

    def test_invalid_key_expression_does_not_hide_other_valid_guard(self):
        s = '''if [ "$flg_ssh" != "1" -a "$channel" = "release" ];then
          return 0
          fi
          if [ "$flg_ssh" != "1" -o "$channel" = "release" ];then
          return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_awk_probe_does_not_execute_init_script(self):
        s = '''touch /should_never_exist_v88
          if [ "$flg_ssh" != "1" -o "$channel" = "release" ]; then
            return 0
          fi'''
        self.assertEqual(self.run_guard(s), 'release_return')

    def test_shell_syntax(self):
        for engine in (('sh', '-n', '-c'), ('busybox', 'ash', '-n', '-c')):
            if engine[0] == 'busybox' and not shutil.which('busybox'):
                continue
            p = subprocess.run([*engine, probe.SSH_BOOT_COMMAND], capture_output=True,
                               text=True, timeout=8)
            self.assertEqual(p.returncode, 0, (engine, p.stderr))


if __name__ == '__main__':
    unittest.main()
