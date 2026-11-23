import unittest
from pathlib import Path
from unittest.mock import patch
from be6500 import gui
from be6500 import ruen_v11_persistent_f18 as f18
from be6500 import ruen_v11_boot_repair_f19 as f19
from be6500.flash_health import FLASH_HEALTH_COMMAND

class CleanRelease(unittest.TestCase):
    def test_cron_unchanged(self):
        self.assertIn('start.sh',f18.LINE)
        self.assertIn('BE6500_RUEN_V11_MANAGER',f18.OWNER)
    def test_f19_exists(self):
        self.assertTrue(callable(f19.repair_and_start))
    def test_nand_readonly(self):
        text=FLASH_HEALTH_COMMAND.lower()
        self.assertNotIn('nandwrite',text)
        self.assertNotIn('flash_erase',text)
        self.assertNotIn('ubiformat',text)
        self.assertNotIn('/dev/mtd',text)
        self.assertIn('/sys/class/ubi',text)
    def test_source_has_no_legacy_candidate_archives(self):
        root=Path(__file__).resolve().parents[1]
        self.assertFalse((root/'localization_payload').exists())
    def test_no_profile_restore(self):
        import inspect
        code=inspect.getsource(gui.ManagerUI.__init__)
        self.assertNotIn('self._restore_temporary_login(silent=True)',code)
        self.assertIn('self.project_path = ""',code)
    def test_clean_buttons_exist(self):
        import inspect
        code=inspect.getsource(gui.ManagerUI._layout)
        self.assertIn('Диагностика и проверка NAND/UBI',code)
        self.assertIn('Удалить локализацию',code)
        self.assertIn('Установить локализацию',code)
        self.assertNotIn('self.btn_ruen_persist_enable',code)

if __name__=='__main__':unittest.main()
