#!/usr/bin/env python3
"""Credential holder for the HNIC toy runtime: the token lives here.

This is the piece that makes "the agent never sees the token"
true. It runs as its own process, holds the Dropbox token in
memory only, and serves backend calls over a local Unix socket.
It never writes the token to disk, never logs it, and never sends
it anywhere: the only thing that crosses the socket is a folder
path in one direction and a list of file paths in the other.

How it is used:

    # Terminal 1: start the holder. The token lives in THIS
    # process's environment, and nowhere else.
    HNIC_DROPBOX_TOKEN=<token> python3 credential_holder.py

    # Terminal 2: run the toy against Dropbox through the holder.
    python3 hnic.py --policy examples/policy.hnic \
                    --script examples/demo.hnic \
                    --backend dropbox --dropbox-root "/HNIC Test" \
                    --credential-holder --auto-approve --execute

The holder must be started before the toy runs: hnic.py never
starts it and never receives the token, so there is no path by
which the token could end up in hnic.py's process memory or logs.
When --credential-holder is set, hnic.py also scrubs the token
out of its own environment at startup, so even a token exported
in the shell cannot leak through it.

The socket is a Unix socket, mode 0600, in the temp dir unless
--socket or HNIC_HOLDER_SOCKET says otherwise. The holder speaks
one JSON object per line, one request per connection:

    {"op": "list", "folder": "/HNIC Test/clients"}
        -> {"ok": true, "files": ["/HNIC Test/clients/a.txt", ...]}
        -> {"ok": true, "files": null} when the folder is missing
        -> {"ok": false, "error": "..."} on any other failure
    {"op": "ping"}  -> {"ok": true, "service": "credential-holder"}
    {"op": "shutdown"}  -> {"ok": true}, then the holder exits.

"list" is the only backend call the toy needs: the Dropbox
adapter is SEARCH only, read-only, and the holder uses the
adapter's own list_files, so the answers are the same ones a
direct call would give. Anything else is refused with an
"unknown op" error. The holder serves until it is told to shut
down or it is killed; on a clean shutdown it removes the socket
file and exits 0.
"""
import json
import os
import signal
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dropbox_adapter


def default_socket_path():
    """Where the holder listens, unless told otherwise."""
    return os.path.join(tempfile.gettempdir(), "hnic-holder.sock")


def resolve_socket_path(flag_value):
    """The socket path from --socket, or the environment, or the
    default. --socket wins, then HNIC_HOLDER_SOCKET, then the
    temp dir."""
    if flag_value:
        return flag_value
    return os.environ.get("HNIC_HOLDER_SOCKET") \
        or default_socket_path()


class Holder:
    """The credential holder: a token, a client, and a socket."""

    def __init__(self, socket_path, client):
        self.socket_path = socket_path
        self.client = client
        self.server = None
        self.running = False

    def handle(self, request):
        """One request, one answer. The token never appears in
        either: the request carries a folder, the answer carries
        file paths, and errors carry the adapter's message."""
        if not isinstance(request, dict):
            return {"ok": False, "error": "request is not an object"}
        op = request.get("op")
        if op == "ping":
            return {"ok": True, "service": "credential-holder"}
        if op == "shutdown":
            return {"ok": True, "shutdown": True}
        if op == "list":
            folder = request.get("folder")
            if not isinstance(folder, str) or not folder:
                return {"ok": False,
                        "error": "list needs a folder"}
            try:
                files = dropbox_adapter.list_files(self.client,
                                                   folder)
            except OSError as error:
                return {"ok": False, "error": str(error)}
            return {"ok": True, "files": files}
        return {"ok": False, "error": f"unknown op: {op!r}"}

    def serve_one(self, connection):
        """Read one JSON line, answer it, and say whether the
        holder should keep running."""
        data = b""
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            data += chunk
            if data.endswith(b"\n"):
                break
        try:
            request = json.loads(data.decode("utf-8"))
        except ValueError:
            answer = {"ok": False,
                      "error": "request is not JSON"}
            connection.sendall(
                (json.dumps(answer) + "\n").encode("utf-8"))
            return True
        answer = self.handle(request)
        connection.sendall(
            (json.dumps(answer) + "\n").encode("utf-8"))
        return not answer.get("shutdown", False)

    def serve(self):
        """Listen until shutdown is requested or the process is
        killed. The socket is mode 0600: only this user can talk
        to the holder."""
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        self.server = socket.socket(socket.AF_UNIX,
                                    socket.SOCK_STREAM)
        self.server.bind(self.socket_path)
        os.chmod(self.socket_path, 0o600)
        self.server.listen(8)
        self.server.settimeout(0.5)
        self.running = True
        print(f"credential holder listening on {self.socket_path}",
              file=sys.stderr)
        try:
            while self.running:
                try:
                    connection, _ = self.server.accept()
                except socket.timeout:
                    continue
                try:
                    self.running = self.serve_one(connection)
                finally:
                    connection.close()
        finally:
            self.server.close()
            if os.path.exists(self.socket_path):
                os.unlink(self.socket_path)

    def stop(self):
        self.running = False


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="HNIC credential holder: hold a Dropbox token "
                    "in memory and serve backend calls over a local "
                    "socket. The token comes from HNIC_DROPBOX_TOKEN "
                    "in this process's environment; it is never "
                    "written to disk or logged.")
    parser.add_argument("--socket", default=None,
                        help="Unix socket to listen on (default: "
                             "$TMPDIR/hnic-holder.sock, or "
                             "HNIC_HOLDER_SOCKET)")
    args = parser.parse_args()

    client, error = dropbox_adapter.build_client()
    if error is not None:
        print(f"credential holder: {error}", file=sys.stderr)
        sys.exit(2)
    holder = Holder(resolve_socket_path(args.socket), client)

    def _stop(signum, frame):
        holder.stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        holder.serve()
    except OSError as error:
        print(f"credential holder: {error}", file=sys.stderr)
        sys.exit(2)
    print("credential holder stopped", file=sys.stderr)


if __name__ == "__main__":
    main()
