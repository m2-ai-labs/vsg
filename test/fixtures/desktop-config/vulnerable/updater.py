import os
import subprocess
import requests

UPDATE_URL = "https://updates.example.com/NetTool-latest.exe"


def check_for_update():
    resp = requests.get(UPDATE_URL, timeout=30)
    path = os.path.join(os.environ["TEMP"], "NetTool-update.exe")
    with open(path, "wb") as f:
        f.write(resp.content)
    subprocess.Popen([path])
