@echo off
pyinstaller app.spec --noconfirm
signtool sign /fd SHA256 /tr http://timestamp.example.com /td SHA256 /a dist\NetTool.exe
