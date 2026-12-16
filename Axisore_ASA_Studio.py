from pathlib import Path
import sys,os,traceback,uuid
ROOT=Path(__file__).resolve().parent
os.chdir(ROOT);sys.dont_write_bytecode=True
from application import asa_deps

def main():
    asa_deps.activate(ROOT)
    if '--install' in sys.argv:
        # Reuse a working runtime without network activity.
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            a=AESGCM(bytes(32));assert a.decrypt(bytes(12),a.encrypt(bytes(12),b'ASA',b'test'),b'test')==b'ASA'
            import tkinter
            print('Existing crypto and Tk support verified.');return
        except Exception:asa_deps.install(ROOT);return
    import tkinter as tk
    from application.studio_gui import Studio
    root=tk.Tk();Studio(root);root.mainloop()
if __name__=='__main__':
    try:main()
    except Exception:
        (ROOT/'logs').mkdir(exist_ok=True)
        with (ROOT/'logs'/('studio-startup-'+uuid.uuid4().hex+'.log')).open('x',encoding='utf-8') as f:f.write(traceback.format_exc())
        traceback.print_exc();sys.exit(1)
