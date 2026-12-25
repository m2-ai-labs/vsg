@echo off
pyinstaller app.spec --noconfirm
copy dist\NetTool.exe release\NetTool.exe
