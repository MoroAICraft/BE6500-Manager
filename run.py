"""BE6500 Clean launcher. Never accesses the router in self-test mode."""
import sys

def main():
    if '--self-test' in sys.argv:
        import tkinter
        import paramiko
        from be6500.embedded_ruen_v11 import load_approved
        load_approved()  # Verify embedded v11 F19 data inside the frozen EXE.
        from be6500.gui import ManagerUI
        root=ManagerUI(load_saved_preferences=False)
        root.withdraw()
        root.update_idletasks()
        root.destroy()
        return 0
    from be6500.gui import main as run_gui
    run_gui()
    return 0

if __name__ == '__main__':
    try: sys.exit(main())
    except Exception:
        if sys.platform=='win32':
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(None,'Ошибка запуска. Проверьте целостность папки.','BE6500 Manager',0x10)
            except Exception: pass
        sys.exit(1)
