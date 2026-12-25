import shlex
import subprocess
import sys

FIXED = "git status --short"


def clone(url):
    # ruleid: vsg-python-subprocess-shell
    subprocess.run("git clone " + url, shell=True, check=True)


def clone_fstring(url):
    # ruleid: vsg-python-subprocess-shell
    subprocess.Popen(f"git clone {url}", shell=True)


def clone_format(url):
    # ruleid: vsg-python-subprocess-shell
    return subprocess.check_output("git clone {}".format(url), shell=True)


def clone_variable():
    command = sys.argv[1]
    # ruleid: vsg-python-subprocess-shell
    subprocess.call(command, shell=True)


def clone_percent(url):
    # ruleid: vsg-python-subprocess-shell
    subprocess.check_call("git clone %s" % url, cwd="/tmp", shell=True)


def safe_literal():
    # ok: vsg-python-subprocess-shell
    subprocess.run("git status --short", shell=True, check=True)


def safe_constant():
    # ok: vsg-python-subprocess-shell
    subprocess.run(FIXED, shell=True, check=True)


def safe_list(url):
    # ok: vsg-python-subprocess-shell
    subprocess.run(["git", "clone", url], check=True)


def safe_no_shell(url):
    # ok: vsg-python-subprocess-shell
    subprocess.run("git clone " + url, shell=False)


def safe_quoted_list(url):
    # ok: vsg-python-subprocess-shell
    subprocess.run(["git", "clone", shlex.quote(url)])
