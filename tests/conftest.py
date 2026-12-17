import importlib.util

# Without the `server` extra (PyJWT) the server tests cannot import: skip them, the client tests still run.
collect_ignore_glob = [] if importlib.util.find_spec("jwt") else ["test_server_*.py"]
