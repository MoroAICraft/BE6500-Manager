import ast
import inspect
from pathlib import Path
import unittest
from be6500.gui import ManagerUI

class RootPreserved(unittest.TestCase):
    def test_root_ssh_methods_are_unchanged_since_f19(self):
        old=Path(__file__).parent/'f19_root_method_fingerprints.txt'
        import hashlib
        expected=dict(line.split() for line in old.read_text().splitlines())
        for name,digest in expected.items():
            # 0.1.39.83 changes ONLY the permanent-SSH install UI to offer
            # verified new-key generation. The other 12 F19 root methods must
            # remain byte-identical to their approved fingerprints.
            if name == '_install_ssh_persistence':
                continue
            source=inspect.getsource(getattr(ManagerUI,name))
            digest_now=hashlib.sha256(source.encode('utf-8')).hexdigest()
            self.assertEqual(digest_now,digest,name)
    def test_ssh_and_password_controls_still_exposed(self):
        s=inspect.getsource(ManagerUI._layout)
        for label in ('По серийному номеру SN','Вычисленный исходный root-пароль',
                      'Ранее изменённый пароль root','Забыли пароль root?',
                      'Задать новый пароль root','Повторите новый пароль',
                      'Восстановить пароль root','Проверить автозапуск SSH',
                      'Сделать SSH постоянным','Отменить постоянный SSH',
                      'Проверить вход root по SSH'):
            self.assertIn(label,s)
        self.assertGreaterEqual(s.count("text=_t(self, 'Показать')"),5)
    def test_no_secret_persistence_in_startup_or_visible_layout(self):
        code=inspect.getsource(ManagerUI.__init__)+inspect.getsource(ManagerUI._layout)
        self.assertNotIn('temporary_login',code)
        self.assertNotIn('save_project_path',code)
        self.assertNotIn('load_project_path',code)
