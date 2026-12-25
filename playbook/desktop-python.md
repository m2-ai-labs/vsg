# Desktop apps (Python on Windows)

OWASP Top 10:2025: A05 Injection, A08 Software or Data Integrity Failures, A02 Security Misconfiguration, A04 Cryptographic Failures. A desktop app runs with the user's rights on a machine the owner does not control. The questions are what it executes, what it trusts from disk and network, where it keeps secrets, and how it updates itself.

## Where to look

- Entry points from the brief (`main.py`, `__main__.py`, GUI code using tkinter, PyQt, PySide, wx, or Windows API modules).
- `subprocess`, `os.system`, `os.startfile`, `ctypes`, `win32api`/`pywin32`, `winreg`, `shutil`, `zipfile`, `tarfile`.
- Network code: `requests`, `urllib`, `httpx`, `socket`, local servers (`http.server`, Flask) bound to a port.
- Persistence: config files, SQLite, `pickle`/`shelve`/`json` state, license files, credential storage, `%APPDATA%`, `%TEMP%`.
- Packaging and updates: PyInstaller or `.spec` files, installer scripts (Inno Setup, NSIS), an auto-update routine, code signing configuration.

## What to check

1. **Command execution.** `subprocess.run(cmd, shell=True)` or `os.system` with a string containing user, file or network data is command injection. Use an argument list with `shell=False` and a fixed executable.
2. **Unsafe deserialization.** `pickle.load`, `shelve`, `yaml.load` without `SafeLoader`, `eval`/`exec` on data read from files, the network or user input. A file the user downloads and opens is untrusted.
3. **TLS verification.** `requests` with `verify=False`, `ssl._create_unverified_context`, disabled hostname checks. Cite each place.
4. **Credential storage.** API keys, tokens or passwords in plain-text config, source constants or the registry. Prefer the Windows Credential Manager (`keyring`). A secret baked into a distributed executable is public.
5. **Local servers and IPC.** A server bound to `0.0.0.0` instead of `127.0.0.1`, no authentication on a local API (any website can call `localhost` from a browser; check CORS and a per-run token), named pipes with open ACLs.
6. **File handling.** Path traversal from archive entries (`zipfile.extractall` on untrusted archives), writing to predictable files in shared temp folders, following links, loading DLLs or plugins from a user-writable folder (DLL search-order hijacking).
7. **Update mechanism.** Updates downloaded over plain HTTP, or without a signature or hash check against a pinned key, let an attacker run code on every installation. Check for HTTPS, integrity verification and downgrade protection.
8. **Privilege.** Requesting administrator rights without need; services or scheduled tasks installed with broad rights; writable files in installation directories that are executed later by an elevated process.
9. **Licensing and trust in the client.** Entitlement checks done only on the machine (patchable) when the product charges for features. Report as Medium when revenue depends on it; offline licenses are a business trade-off, not always a flaw.
10. **Logging and data.** Logs or crash dumps containing tokens, personal data or file contents sent to a remote service.
11. **Dependencies.** Requirements pinned with hashes where practical; see `supply-chain.md`.

## What safe looks like

```python
subprocess.run(["7z", "a", str(out_dir / "report.zip"), "--", str(source)], shell=False, check=True)
if not verify_signature(package, PINNED_PUBLIC_KEY):
    raise UpdateRejected()
```

## What a finding looks like

```python
subprocess.run(f"7z a report.zip {user_name}", shell=True)
settings = pickle.load(open(downloaded_path, "rb"))
urllib.request.urlretrieve(update_url, "update.exe"); os.startfile("update.exe")
```

**Weakness classes:** `injection`, `unsafe-file-handling`, `secret-exposure`, `insecure-configuration`, `missing-signature-verification` (unsigned updates).

`area:desktop-python` stands for this playbook. Attach each finding to the most specific item that holds it (a route, or `area:desktop-python`), with area `desktop-python`.

## Prove it

Write a plain script that calls the real function with a harmless marker, replaces the dangerous call with a recorder, and prints the proof line itself. Run it as a script: test runners such as pytest can hide output or add text to the line.

```python
# tests/security/proof_export.py   command: python tests/security/proof_export.py
import os, subprocess, sys
sys.path.insert(0, os.getcwd())
from app.export import export_report

calls = []
subprocess.run = lambda *a, **k: calls.append((a, k))
export_report("name & calc.exe")
if not calls:
    raise SystemExit("control failed: the export did not run")
outcome = "reproduced" if any(k.get("shell") for _, k in calls) else "not-reproduced"
print(f"VSG-PROOF {os.environ['VSG_PROOF_TOKEN']} {outcome}")
```

Never execute downloaded or untrusted files.

## Severity guidance

- **Critical**: remote or file-borne code execution without user consent (unsigned updates over HTTP, `pickle` of network data, `shell=True` fed by network data).
- **High**: command injection from a locally opened file or user-supplied name; hard-coded service credentials in the shipped app; unauthenticated local server reachable from web pages.
- **Medium**: `verify=False` against a first-party API; plain-text token storage; DLL loading from a writable folder.
- **Observation, not a finding**: verbose logs, unneeded privileges that no path exploits.

## Common false positives

- `subprocess` with an argument list, `shell=False`, and a fixed executable path.
- `pickle` used on files the app itself wrote in a per-user protected folder, with nothing else able to write there (note as Low at most).
- `verify=False` inside tests or for a clearly local development server behind a flag.
- Test and fixture files, build scripts and `.spec` data that never ship.
- Windows API use that is documented and needed (registry reads of the app's own keys).
