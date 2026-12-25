import ssl

import requests


def fetch(url):
    # ruleid: vsg-python-requests-verify-false
    return requests.get(url, timeout=10, verify=False)


def submit(url, data):
    # ruleid: vsg-python-requests-verify-false
    return requests.post(url, json=data, verify=False)


def session_attribute():
    session = requests.Session()
    # ruleid: vsg-python-requests-verify-false
    session.verify = False
    return session


def session_call(url):
    session = requests.Session()
    # ruleid: vsg-python-requests-verify-false
    return session.get(url, verify=False)


def safe_default(url):
    # ok: vsg-python-requests-verify-false
    return requests.get(url, timeout=10)


def safe_explicit(url):
    # ok: vsg-python-requests-verify-false
    return requests.get(url, timeout=10, verify=True)


def safe_private_ca(url):
    # ok: vsg-python-requests-verify-false
    return requests.get(url, timeout=10, verify="/etc/ssl/company-ca.pem")


def safe_other_library(client, url):
    # A different library's verify flag is not covered by this rule.
    # ok: vsg-python-requests-verify-false
    return client.get(url, verify=False)
