"""Field-report regressions: runtime UBI identifiers + usable /data preflight.

All simulated shell checks run against temporary computer files. No device,
network, real root crontab, persistent settings or real /data are touched.
"""
from __future__ import annotations
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from be6500 import embedded_ruen_v11 as emb
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_cron_candidate_f13 as f13
from be6500 import ruen_v11_state_probe as state11
from be6500 import ruen_factory_languages as factory
from be6500 import flash_health as fh
from be6500.topology import Topology
from be6500.core import SafetyError


def topo_for(ubi=((0, 23), (1, 19)), volumes=((0, 1, 'cfg'),
                                                (1, 0, 'kernel'), (1, 1, 'ubi_rootfs'))):
    entries = []
    names = {19:'rootfs', 20:'rootfs_1', 22:'crash', 23:'overlay'}
    for i in range(27):
        entries.append(SimpleNamespace(number=i, name=names.get(i,'test'+str(i)),
                                       size=42*1024*1024 if i in (19,20) else 1024*1024))
    plan = SimpleNamespace(partitions=tuple(entries),layout_fingerprint='safe-fixture')
    types = tuple((i,'ubi' if i>=24 else 'nand') for i in range(27))
    return Topology(plan, types, tuple(ubi), tuple(volumes))


class ReadOnlyNandWithDynamicUbi(unittest.TestCase):
    def test_swapped_ubi_numbers_are_not_nand_fault(self):
        topology=topo_for()
        script=fh.flash_health_command(topology)
        self.assertIn('for n in 0 1; do',script)
        self.assertIn('for q in 0_1 1_0 1_1; do',script)
        raw=('M|19|ecc_failures|0\nM|19|size|44040192\n'
             'U|0|mtd_num|23\nU|1|mtd_num|19\n'
             'U|0|ro_mode|0\nU|1|ro_mode|0\n'
             'V|0|1|name|cfg\nV|1|0|name|kernel\nV|1|1|name|ubi_rootfs\n')
        result=fh.parse_flash_health(raw,topology)
        self.assertEqual(result.assessment()[0],'ok')
        joined='\n'.join(result.lines())
        self.assertIn('ubi0 → mtd23',joined)
        self.assertIn('ubi1 → mtd19',joined)
        with patch.object(fh,'inspect_topology',return_value=topology):
            fake=SimpleNamespace(run=lambda cmd,**kwargs:(0,raw,''))
            self.assertEqual(fh.inspect_flash_health(fake,topology).assessment()[0],'ok')

    def test_nonstandard_ubi_indices_are_read_from_discovery(self):
        topology=topo_for(((3,19),(7,23)),((3,0,'kernel'),(3,1,'ubi_rootfs'),(7,1,'cfg')))
        cmd=fh.flash_health_command(topology)
        self.assertIn('for n in 3 7; do',cmd)
        self.assertIn('for q in 3_0 3_1 7_1; do',cmd)
        self.assertNotIn('__UBI_IDS__',cmd)
        self.assertNotIn('__VOLUME_IDS__',cmd)

    def test_missing_one_ubi_parent_gives_partial_report_not_false_ok(self):
        topology=topo_for(((7,23),),((7,1,'cfg'),))
        cmd=fh.flash_health_command(topology)
        self.assertIn('for n in 7; do',cmd)
        report=fh.parse_flash_health('M|19|ecc_failures|0\nU|7|mtd_num|23\nU|7|ro_mode|0\n',topology)
        self.assertEqual(report.assessment()[0],'unknown')
        self.assertIn('ВНИМАНИЕ', '\n'.join(report.lines()))

    def test_unverified_parent_or_mismatch_refused_as_clean(self):
        topo=topo_for(((0,19),(1,23),(2,20)),((0,0,'kernel'),(1,1,'cfg')))
        report=fh.parse_flash_health('M|19|ecc_failures|0\nU|0|mtd_num|19\nU|1|mtd_num|23\nU|1|ro_mode|0\n',topo)
        self.assertEqual(report.assessment()[0],'unknown')
        bad='M|19|ecc_failures|0\nU|0|mtd_num|20\n'
        with self.assertRaises(SafetyError):fh.parse_flash_health(bad,topo)

    def test_duplicate_ubi_parent_is_blocked(self):
        t=topo_for(((0,19),(1,19)),((0,0,'kernel'),))
        with self.assertRaises(SafetyError):fh.flash_health_command(t)

    def test_out_of_range_ubi_id_blocked(self):
        t=topo_for(((77,19),(1,23)),((77,0,'kernel'),))
        with self.assertRaises(SafetyError):fh.flash_health_command(t)

    def test_unknown_metadata_rejected_without_silent_parsing(self):
        t=topo_for()
        with self.assertRaises(SafetyError):fh.parse_flash_health('U|9|ro_mode|0\n',t)
        with self.assertRaises(SafetyError):fh.parse_flash_health('M|19|ecc_failures|0\nM|19|ecc_failures|0\n',t)

    def test_topology_drift_refuses_even_for_readonly_diagnostic(self):
        old = topo_for()
        changed = topo_for(((0, 19), (2, 23)), ((0, 0, 'kernel'), (2, 1, 'cfg')))
        with patch.object(fh, 'inspect_topology', return_value=changed):
            with self.assertRaisesRegex(SafetyError, 'Структура MTD/UBI изменилась'):
                fh.inspect_flash_health(SimpleNamespace(run=lambda cmd,**kw: (0, '', '')), old)

    def test_physical_mtd_anchor_remains_mandatory(self):
        old = topo_for()
        original = old.plan.partitions
        changed_parts = list(original)
        changed_parts[23] = SimpleNamespace(number=23, name='foreign', size=1024*1024)
        changed = Topology(SimpleNamespace(partitions=tuple(changed_parts),layout_fingerprint='safe-fixture'),
                           old.mtd_types, old.ubi_devices, old.ubi_volumes)
        with patch.object(fh, 'inspect_topology', return_value=changed):
            with self.assertRaisesRegex(SafetyError, 'mtd23'):
                fh.inspect_flash_health(SimpleNamespace(run=lambda cmd,**kw: (0, '', '')), changed)

    @unittest.skipUnless(shutil.which('sh'),'POSIX sh syntax test')
    def test_dynamic_read_only_shell_syntax(self):
        for topo in (topo_for(),topo_for(((3,19),(7,23)),((3,1,'ubi_rootfs'),(7,1,'cfg')))):
            script=fh.flash_health_command(topo)
            result=subprocess.run(['sh','-n'],input=script,text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            for item in ('/dev/mtd','ubiformat','nandwrite','mount -o','ubiattach','ubidetach','rm -'):
                self.assertNotIn(item,script.lower())


@unittest.skipUnless(os.name=='posix' and shutil.which('sh'),'POSIX-only filesystem fixture')
class SpacePreflightFixture(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='be6500-space-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.bin=self.root/'bin';self.bin.mkdir()
        self.mount=self.root/'mounts';self.mount.write_text('ubi1_1 /data ubifs rw,relatime 0 0\n')
        self.cron=self.root/'cron';self.cron.write_text('*/10 * * * * /bin/other\n')
        self.kib=3200
        self.wrap=False
        self.tamper=None
        self.checked=[]

    def simulate_remote(self,cmd,**kwargs):
        if 'printf "SPACE|' not in cmd:
            return (0,'FAKE_F13\n','')
        self.checked.append(cmd)
        script=cmd.replace('/proc/mounts',str(self.mount)).replace(f18.CRON,str(self.cron))
        shell_df=self.bin/'df'
        if self.wrap:
            output='Filesystem 1K-blocks Used Available Use% Mounted on\\nubi1_1\\n 8192 1000 '+str(self.kib)+' 13% /data\\n'
        else:
            output='Filesystem 1K-blocks Used Available Use% Mounted on\\nubi1_1 8192 1000 '+str(self.kib)+' 13% /data\\n'
        if self.tamper is not None:output=self.tamper
        shell_df.write_text("#!/bin/sh\ncat <<'EOF'\n" + output.replace('\\n', '\n') + "EOF\n")
        shell_df.chmod(0o700)
        env=os.environ.copy();env['PATH']=str(self.bin)+':'+env['PATH']
        p=subprocess.run(['/bin/sh','-c',script],capture_output=True,text=True,env=env,timeout=10)
        return (p.returncode,p.stdout,p.stderr)

    def check(self):
        pkg=emb.load_approved()
        flags={'owner':'absent','other_luci_mounts':'no','required_tools':'yes','tmpfs':'yes'}
        flags.update({'mount_'+name:'none' for name in ('i18n','inc','index','apindex','wifi')})
        with (patch.object(f18,'_read_status',return_value={'directory':'absent','enabled':'absent','cron_line':'absent'}),
              patch.object(f18,'_run',return_value='READY\n'),
              patch.object(state11,'inspect',return_value=SimpleNamespace(flags=flags)),
              patch.object(factory,'preflight_accept_missing',return_value='check stock'),
              patch.object(factory,'inspect_initial',return_value='both'),
              patch.object(f13,'command',return_value='fake cron topology'),
              patch.object(f13,'parse',return_value='fake parsed'),
              patch.object(f13,'classify',return_value='DEFERRED_CRON_STATIC_CANDIDATE_NOT_INSTALLABLE')):
            return emb._check_router(SimpleNamespace(run=self.simulate_remote),pkg)

    def test_realistic_3mib_free_is_safe_instead_of_fixed_4mib_refusal(self):
        self.kib=3200
        self.assertEqual(self.check(),'both')
        self.assertEqual(len(self.checked),1)
        self.assertIn('512 * 1024',Path(emb.__file__).read_text())

    def test_wrapped_df_output_passes(self):
        self.kib=3100;self.wrap=True
        self.assertEqual(self.check(),'both')

    def test_low_space_rejected_with_actual_numbers(self):
        self.kib=1100
        with self.assertRaisesRegex(SafetyError,r'1100 КиБ доступно, .* необходимо не менее'):
            self.check()

    def test_unknown_df_fails_closed(self):
        self.tamper='Filesystem X Y Z /data\\n'
        with self.assertRaises(SafetyError):self.check()

    def test_no_ubifs_rw_fails_closed(self):
        self.mount.write_text('ubi1_1 /data ubifs ro,relatime 0 0\n')
        with self.assertRaises(SafetyError):self.check()

    def test_heavy_cron_needs_more_room(self):
        self.cron.write_bytes(b'X'*420000)
        self.kib=2800
        with self.assertRaises(SafetyError):self.check()


if __name__=='__main__':unittest.main()
