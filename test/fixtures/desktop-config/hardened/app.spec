# PyInstaller spec (fixture)
a = Analysis(['main.py'])
exe = EXE(a.pure, a.scripts, name='NetTool')
