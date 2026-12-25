import os

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/api/scan", methods=["POST"])
def scan():
    return jsonify(ok=True)


def serve_everywhere():
    # ruleid: vsg-flask-public-bind
    app.run(host="0.0.0.0", port=5000)


def serve_everywhere_ipv6():
    # ruleid: vsg-flask-public-bind
    app.run(debug=False, host="::", port=5000)


def serve_positional():
    # ruleid: vsg-flask-public-bind
    app.run("0.0.0.0", 5000)


def serve_other_object(worker):
    # Not the Flask app: a different object that happens to have a run method.
    # ok: vsg-flask-public-bind
    worker.run(host="0.0.0.0")


def serve_local():
    # ok: vsg-flask-public-bind
    app.run(host="127.0.0.1", port=5000)


def serve_default():
    # ok: vsg-flask-public-bind
    app.run(port=5000)


def serve_from_config():
    # ok: vsg-flask-public-bind
    app.run(host=os.environ.get("BIND_HOST", "127.0.0.1"), port=5000)
