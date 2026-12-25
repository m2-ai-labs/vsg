"""SAFE: the same jobs without shell execution, with TLS verification and with JSON."""
import json
import subprocess

import requests


def clone(url):
    subprocess.run(["git", "clone", url], check=True)


def fetch(url):
    return requests.get(url, timeout=10)


def load_job(blob):
    return json.loads(blob)
