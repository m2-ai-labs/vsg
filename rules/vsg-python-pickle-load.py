import json
import pickle
import dill


def from_request(request):
    # ruleid: vsg-python-pickle-load
    return pickle.loads(request.data)


def from_file(path):
    with open(path, "rb") as handle:
        # ruleid: vsg-python-pickle-load
        return pickle.load(handle)


def from_queue(message):
    # ruleid: vsg-python-pickle-load
    return dill.loads(message.body)


def safe_literal():
    # ok: vsg-python-pickle-load
    return pickle.loads(b"\x80\x04N.")


def safe_json(request):
    # ok: vsg-python-pickle-load
    return json.loads(request.data)


def safe_dump(value):
    # Writing a pickle is not the dangerous direction.
    # ok: vsg-python-pickle-load
    return pickle.dumps(value)
