import hashlib
import os
import subprocess
import requests

UPDATE_URL = "https://updates.example.com/NetTool-latest.exe"
EXPECTED_SHA256_URL = "https://updates.example.com/NetTool-latest.exe.sha256"


def check_for_update():
    resp = requests.get(UPDATE_URL, timeout=30)
    expected = requests.get(EXPECTED_SHA256_URL, timeout=30).text.strip()
    if hashlib.sha256(resp.content).hexdigest() != expected:
        raise RuntimeError("update rejected")
    path = os.path.join(os.environ["TEMP"], "NetTool-update.exe")
    with open(path, "wb") as f:
        f.write(resp.content)
    subprocess.Popen([path])
