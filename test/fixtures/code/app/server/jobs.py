"""PLANTED: shell execution on variable input, disabled TLS verification and unsafe deserialization."""
import pickle
import subprocess

import requests


def clone(url):
    # vsg-python-subprocess-shell
    subprocess.run("git clone " + url, shell=True, check=True)


def fetch(url):
    # vsg-python-requests-verify-false
    return requests.get(url, timeout=10, verify=False)


def load_job(blob):
    # vsg-python-pickle-load
    return pickle.loads(blob)
