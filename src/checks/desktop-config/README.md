# desktop-config

Looks at how a Python desktop app for Windows is packaged, signed and updated.

## What it finds

- No code-signing step (a digital signature that shows the app really comes from you).
- Update code that downloads a file and runs it with no visible check that the file is genuine.
- A note listing the program and installer files found in build folders.

## When it runs

Only with `--extended`, at Deep and Launch level, for Python projects that use a packaging tool such as PyInstaller, cx_Freeze or Nuitka. Needs no outside tool and does not use the network.

## Limits

- It searches text for known tool names and code shapes. It can miss an unsafe updater or flag a safe one.
- Signing done outside the project cannot be seen.
- It does not inspect the built program or check that a signature is valid.
- Apps made with Electron, Tauri, .NET or anything other than Python are not checked.
- Its findings are warnings and never block.
