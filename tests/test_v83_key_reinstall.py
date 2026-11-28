"""Regression tests for v83 empty/missing RSA host-key recovery.

Tests operate on mocked root-SSH calls and disposable Linux filesystem fixtures;
never connect to a router or modify real /data, /etc, UCI, NVRAM or host keys.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch, call
from be6500 import ssh_persist_action as ssh
from be6500 import ssh_key_generation_v83 as gen
from be6500.gui import ManagerUI
from be6500.core import SafetyError

VALID = dict(ssh_en='disabled', init_script='executable', rc_link='present',
             channel='release', release_guard='release_return', data_mount='ubi1_rw',
             firewall_service='linked', target_slot='free', current_host_key='regular')


class KeyRouting(unittest.TestCase):
    def test_new_key_on_empty_stock_and_missing_stock(self):
        for state in ('empty','missing'):
            with self.subTest(state=state):
                with patch.object(ssh,'inspect_ssh_boot',return_value=SimpleNamespace(**(VALID|{'current_host_key':state}))), \
                     patch.object(ssh,'_exec_fixed') as operation:
                    result=ssh.install_persistent_ssh(object())
                self.assertEqual(result,'generated')
                self.assertEqual(operation.call_count,2)
                self.assertEqual(operation.call_args_list[0].args[1],
                                 gen.generated_install_command(state,ssh.BOOT_SCRIPT,ssh.SCRIPT_SHA))
                self.assertEqual(operation.call_args_list[0].kwargs['timeout'],120)
                self.assertEqual(operation.call_args_list[1].args[1],ssh.VERIFY_COMMAND)

    def test_existing_stock_key_uses_original_unmodified_path(self):
        with patch.object(ssh,'inspect_ssh_boot',return_value=SimpleNamespace(**VALID)), \
             patch.object(ssh,'_exec_fixed') as operation:
            self.assertEqual(ssh.install_persistent_ssh(object()),'copied')
        self.assertEqual(operation.call_args_list[0].args[1],ssh.INSTALL_COMMAND)
        self.assertEqual(operation.call_args_list[1].args[1],ssh.VERIFY_COMMAND)

    def test_generated_command_refuses_unsupported_state(self):
        for state in ('regular','link','other','', 'missing\nrm -rf /'):
            with self.subTest(state=state):
                with self.assertRaises(SafetyError):
                    gen.generated_install_command(state,ssh.BOOT_SCRIPT,ssh.SCRIPT_SHA)

    def test_source_key_condition_is_rechecked(self):
        empty=gen.generated_install_command('empty',ssh.BOOT_SCRIPT,ssh.SCRIPT_SHA)
        missing=gen.generated_install_command('missing',ssh.BOOT_SCRIPT,ssh.SCRIPT_SHA)
        self.assertIn('[ -f /etc/dropbear/dropbear_rsa_host_key ]',empty)
        self.assertIn('[ ! -s /etc/dropbear/dropbear_rsa_host_key ]',empty)
        self.assertIn('[ ! -e /etc/dropbear/dropbear_rsa_host_key ]',missing)
        for s in (empty,missing):
            for token in ('mkdir -m 700 /data/be6500_ssh.pending',
                          'dropbearkey -t rsa -s 2048',
                          'dropbearkey -y -f',
                          'chmod 600 /data/be6500_ssh.pending/dropbear_rsa_host_key',
                          'mv /data/be6500_ssh.pending /data/be6500_ssh',
                          'uci commit firewall', 'trap \'cleanup_stage\' 0'):
                self.assertIn(token,s)
            self.assertNotIn('nvram set',s)
            self.assertNotIn('nvram commit',s)
            self.assertNotIn('rm -rf',s)
            self.assertNotIn('rm /etc/',s)
            self.assertNotIn('dropbear -R',s)
            self.assertEqual(s.count('uci commit firewall'),1)
            self.assertLess(s.find('dropbearkey -y'),s.find('mv /data/be6500_ssh.pending'))
            self.assertLess(s.find('mv /data/be6500_ssh.pending'),s.find('uci set firewall.be6500_ssh='))
            if shutil.which('sh'):
                self.assertEqual(subprocess.run(['sh','-n'],input=s,text=True,capture_output=True).returncode,0)

    def test_no_changes_to_existing_root_or_ssh_boot_script(self):
        from pathlib import Path
        p=Path(__file__).parent/'v81_ssh_write_fingerprints.txt'
        expected=dict(row.split() for row in p.read_text().splitlines())
        for key in ('BOOT_SCRIPT','INSTALL_COMMAND','UNINSTALL_COMMAND','VERIFY_COMMAND'):
            self.assertEqual(hashlib.sha256(getattr(ssh,key).encode()).hexdigest(),expected[key])

    def test_error_message_specifies_keygen_failure_without_secret_output(self):
        fake=SimpleNamespace(run=lambda *a,**kw:(28,'',''))
        with self.assertRaisesRegex(SafetyError,'dropbearkey'):
            ssh._exec_fixed(fake,'fake','OK',timeout=120,operation='generated_key_install')
        with self.assertRaisesRegex(SafetyError,'частичным'):
            ssh._exec_fixed(fake,'fake','OK')

    def test_gui_explains_fingerprint_change_and_keeps_uninstall(self):
        import inspect
        src=inspect.getsource(ManagerUI._install_ssh_persistence)
        self.assertIn('НОВЫЙ SSH-КЛЮЧ СОЗДАН',src)
        self.assertIn('отпечаток',src)
        self.assertIn('install_persistent_ssh(sess)',src)
        self.assertIn('web.recheck()',src)
        self.assertIn('inspect_persistent_ssh_state(sess)',src)
        self.assertIn('inspect_ssh_boot(sess)',src)
        self.assertIn('uninstall_persistent_ssh(sess)',inspect.getsource(ManagerUI._remove_ssh_persistence))


@unittest.skipUnless(os.name=='posix' and shutil.which('sh'),'POSIX-only isolated shell fixtures')
class GeneratedKeyShellFixture(unittest.TestCase):
    """Mocked commands in disposable temp directories, no actual device I/O."""
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='be65-v83-key-')
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.data=self.root/'data'; self.data.mkdir()
        self.etc=self.root/'etc';(self.etc/'config').mkdir(parents=True)
        (self.etc/'dropbear').mkdir()
        self.stock=self.etc/'dropbear'/'dropbear_rsa_host_key'
        self.stock.write_bytes(b'')
        self.firewall=self.etc/'config'/'firewall';self.firewall.write_text('config defaults\n')
        self.mounts=self.root/'proc_mounts'
        self.mounts.write_text(f'ubi1:cfg {self.data} ubifs rw,sync 0 0\n')
        self.bin=self.root/'mockbin';self.bin.mkdir()
        self.uci_state=self.root/'uci_state';self.uci_state.mkdir()
        self.env=os.environ.copy()
        self.env['PATH']=str(self.bin)+os.pathsep+self.env['PATH']
        self.env['MOCK_UCI_DIR']=str(self.uci_state)
        self.env['MOCK_KEY_ID']='1'
        self.env['MOCK_SSH_BOOT_PATH']=str(self.data/'be6500_ssh'/'start_ssh.sh')
        self.mk_uci()
        self.mk_keygen()

    def mk_uci(self):
        script='''#!/bin/sh
[ "$1" = -q ] && shift
case "$1" in
 get)
  [ -f "$MOCK_UCI_DIR/commit" ] || exit 1
  case "$2" in
   firewall.be6500_ssh) echo include;;
   firewall.be6500_ssh.type) echo script;;
   firewall.be6500_ssh.path) echo "$MOCK_SSH_BOOT_PATH";;
   firewall.be6500_ssh.enabled) echo 1;;
   *) exit 1;;
  esac;;
 changes) if [ -f "$MOCK_UCI_DIR/pending" ]; then echo dirty; fi;;
 set) echo "$2" >> "$MOCK_UCI_DIR/sets";;
 commit)
  [ -z "$MOCK_COMMIT_FAIL" ] || exit 98
  if [ -f "$MOCK_UCI_DIR/deleting" ]; then
   rm -f "$MOCK_UCI_DIR/commit" "$MOCK_UCI_DIR/deleting"
  else touch "$MOCK_UCI_DIR/commit"; fi;;
 delete) touch "$MOCK_UCI_DIR/deleting";;
 *) exit 2;;
esac
'''
        p=self.bin/'uci';p.write_text(script);p.chmod(0o755)

    def mk_keygen(self):
        script='''#!/bin/sh
if [ "$1" = -t ]; then
 [ "$2" = rsa ] && [ "$3" = -s ] && [ "$4" = 2048 ] && [ "$5" = -f ] || exit 90
 [ -z "$MOCK_DROPBEARKEY_FAIL" ] || exit 91
 printf 'mock-key-%s\\n' "$MOCK_KEY_ID" > "$6"
 exit 0
fi
if [ "$1" = -y ] && [ "$2" = -f ]; then
 [ -z "$MOCK_DROPBEARKEY_Y_FAIL" ] || exit 92
 grep -q '^mock-key-' "$3"
 exit $?
fi
exit 93
'''
        p=self.bin/'dropbearkey';p.write_text(script);p.chmod(0o755)

    def rewrite(self, cmd):
        # Preserve literal BOOT_SCRIPT inside heredoc and its preapproved SHA.
        opening="<<'BE6500_BOOT_SCRIPT_END'\n";closing='BE6500_BOOT_SCRIPT_END\n'
        a,rest=cmd.split(opening,1)
        body,b=rest.split(closing,1)
        replacements=[('/data/be6500_ssh.pending',str(self.data/'be6500_ssh.pending')),
                      ('/data/be6500_ssh',str(self.data/'be6500_ssh')),
                      ('/etc/dropbear/dropbear_rsa_host_key',str(self.stock)),
                      ('/etc/config/firewall',str(self.firewall)),
                      ('/proc/mounts',str(self.mounts)),
                      ('/data',str(self.data))]
        for i,(before,after) in enumerate(replacements):
            tag=f'__FIXTURE_PATH_{i}__'
            a=a.replace(before,tag)
            b=b.replace(before,tag)
        for i,(_,after) in enumerate(replacements):
            tag=f'__FIXTURE_PATH_{i}__'
            a=a.replace(tag,after)
            b=b.replace(tag,after)
        return a+opening+body+closing+b

    def exec_script(self, cmd):
        return subprocess.run(['/bin/sh','-c',self.rewrite(cmd)],env=self.env,
                              capture_output=True,text=True,timeout=20)

    def generated_script(self,stock='empty'):
        return gen.generated_install_command(stock,ssh.BOOT_SCRIPT,ssh.SCRIPT_SHA)

    def test_generate_success_then_verify_and_delete_then_regenerate(self):
        result=self.exec_script(self.generated_script())
        self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
        self.assertEqual(result.stdout,'INSTALLED|1\n')
        key=self.data/'be6500_ssh'/'dropbear_rsa_host_key'
        self.assertEqual(key.read_text(),'mock-key-1\n')
        self.assertEqual(key.stat().st_mode & 0o777,0o600)
        self.assertEqual((self.data/'be6500_ssh').stat().st_mode & 0o777,0o700)
        self.assertTrue((self.uci_state/'commit').exists())
        self.assertFalse((self.data/'be6500_ssh.pending').exists())
        # Read-only verification of all existing v82 expectations (rewritten).
        verified=self.exec_verify()
        self.assertEqual(verified.returncode,0,(verified.stdout,verified.stderr))
        self.assertEqual(verified.stdout,'VERIFIED|1\n')
        # Uninstall only our files and section (requires rewriting ordinary
        # command without embedded script heredoc).
        removed=self.exec_uninstall()
        self.assertEqual(removed.returncode,0,(removed.stdout,removed.stderr))
        self.assertFalse((self.data/'be6500_ssh').exists())
        self.assertFalse((self.uci_state/'commit').exists())
        self.env['MOCK_KEY_ID']='2'
        second=self.exec_script(self.generated_script())
        self.assertEqual(second.returncode,0,(second.stdout,second.stderr))
        self.assertEqual(key.read_text(),'mock-key-2\n')
        self.assertEqual(self.stock.stat().st_size,0)
        self.assertEqual(self.firewall.read_text(),'config defaults\n')

    def exec_verify(self):
        s=ssh.VERIFY_COMMAND
        for a,b in [('/data/be6500_ssh',str(self.data/'be6500_ssh'))]:s=s.replace(a,b)
        return subprocess.run(['/bin/sh','-c',s],env=self.env,capture_output=True,text=True,timeout=10)

    def exec_uninstall(self):
        s=ssh.UNINSTALL_COMMAND
        for a,b in [('/data/be6500_ssh',str(self.data/'be6500_ssh'))]:s=s.replace(a,b)
        # Mock UCI does not implement transient set/unset; our uninstall uses
        # commit and all precise checks, so retain same stubs.
        return subprocess.run(['/bin/sh','-c',s],env=self.env,capture_output=True,text=True,timeout=10)

    def test_missing_stock_key_is_supported(self):
        self.stock.unlink()
        run=self.exec_script(self.generated_script('missing'))
        self.assertEqual(run.returncode,0,(run.stdout,run.stderr))
        self.assertFalse(self.stock.exists())

    def test_changed_stock_key_fails_before_write(self):
        self.stock.write_text('changed')
        p=self.exec_script(self.generated_script())
        self.assertEqual(p.returncode,20)
        self.assertFalse((self.data/'be6500_ssh').exists())
        self.assertFalse((self.data/'be6500_ssh.pending').exists())
        self.assertFalse((self.uci_state/'commit').exists())

    def test_key_generation_failure_removes_only_staging_files(self):
        self.env['MOCK_DROPBEARKEY_FAIL']='1'
        p=self.exec_script(self.generated_script())
        self.assertEqual(p.returncode,28,(p.stdout,p.stderr))
        self.assertFalse((self.data/'be6500_ssh.pending').exists())
        self.assertFalse((self.data/'be6500_ssh').exists())
        self.assertFalse((self.uci_state/'commit').exists())

    def test_key_validation_failure_removes_only_staging_files(self):
        self.env['MOCK_DROPBEARKEY_Y_FAIL']='1'
        p=self.exec_script(self.generated_script())
        self.assertEqual(p.returncode,29,(p.stdout,p.stderr))
        self.assertFalse((self.data/'be6500_ssh.pending').exists())
        self.assertFalse((self.data/'be6500_ssh').exists())
        self.assertFalse((self.uci_state/'commit').exists())

    def test_foreign_pending_or_installed_dir_blocks_without_changes(self):
        for d in ('be6500_ssh.pending','be6500_ssh'):
            folder=self.data/d
            folder.mkdir(); (folder/'foreign.txt').write_text('leave me alone')
            p=self.exec_script(self.generated_script())
            self.assertNotEqual(p.returncode,0)
            self.assertEqual((folder/'foreign.txt').read_text(),'leave me alone')
            self.assertFalse((self.uci_state/'commit').exists())
            (folder/'foreign.txt').unlink();folder.rmdir()

    def test_firewall_pending_blocks_before_keygen(self):
        (self.uci_state/'pending').write_text('other administrator')
        p=self.exec_script(self.generated_script())
        self.assertEqual(p.returncode,24)
        self.assertFalse((self.data/'be6500_ssh.pending').exists())
        self.assertFalse((self.data/'be6500_ssh').exists())

    def test_ubi_mismatch_blocks_before_creating_key(self):
        self.mounts.write_text(f'/dev/sda {self.data} ext4 rw 0 0\n')
        p=self.exec_script(self.generated_script())
        self.assertEqual(p.returncode,25)
        self.assertFalse((self.data/'be6500_ssh.pending').exists())

    def test_commit_failure_leaves_owned_files_for_recovery_not_autoretry(self):
        self.env['MOCK_COMMIT_FAIL']='1'
        p=self.exec_script(self.generated_script())
        self.assertNotEqual(p.returncode,0)
        self.assertTrue((self.data/'be6500_ssh').is_dir())
        self.assertFalse((self.data/'be6500_ssh.pending').exists())
        self.assertFalse((self.uci_state/'commit').exists())
        again=self.exec_script(self.generated_script())
        self.assertEqual(again.returncode,21)


if __name__=='__main__':unittest.main()
