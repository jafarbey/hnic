#!/usr/bin/env python3
"""Dropbox adapter for the HNIC toy runtime: SEARCH only, read-only.

This module is the first real adapter: it lets SEARCH run against a
real Dropbox folder instead of a folder on the local disk. The policy
check still runs first, in hnic.py, before anything here is called —
a denied SEARCH never reaches Dropbox. There are no write calls in
this module at all: no upload, no share, no delete, no move. SEARCH
is the only verb it serves, and it only reads.

The runtime holds the token, never the agent: the token comes from
the HNIC_DROPBOX_TOKEN environment variable, and nothing in this
module prints it, logs it, or writes it anywhere. The Dropbox SDK
is imported lazily, only when a client is built, so the local toy
runs without it; `pip install dropbox` adds it.

One honest limit, stated here and in the README: this adapter proves
the translation — the same policy, the same decision, against real
files. It does not prove the token claim, because the toy runs in
one process. The runtime as a separate process holding the token,
with the agent talking to it over a socket, is the piece that makes
"the agent never sees the token" true. That split is still to come.
"""
import os

TOKEN_ENV = "HNIC_DROPBOX_TOKEN"


def resolve_dropbox_path(root, path):
    """Resolve a written folder against a Dropbox root, once.

    Mirrors hnic.resolve_path, but for Dropbox paths: no symlinks,
    no local disk. Returns the Dropbox path ("/HNIC Test/clients"),
    or None when the path climbs out of the root.
    """
    root_parts = [p for p in root.strip("/").split("/") if p]
    parts = list(root_parts)
    for piece in path.strip().strip('"').split("/"):
        if piece in ("", "."):
            continue
        if piece == "..":
            if len(parts) <= len(root_parts):
                return None
            parts.pop()
            continue
        parts.append(piece)
    return "/" + "/".join(parts)


def _is_file(entry):
    """True for a file entry, false for a folder.

    The Dropbox SDK's FileMetadata carries a size; FolderMetadata
    does not. The fake client in the tests mirrors that shape.
    """
    return hasattr(entry, "size")


def _is_dropbox_error(error):
    """True when the error is a Dropbox SDK error.

    The SDK's base exception covers ApiError, AuthError, and the
    rest, so an expired token becomes an OSError the runtime can
    log as a failure, not a traceback after the decision line.
    The fake client in the tests raises stand-ins with the same
    class names, so the name check covers those too.
    """
    try:
        import dropbox
        if isinstance(error, dropbox.exceptions.DropboxException):
            return True
    except ImportError:
        pass
    return error.__class__.__name__ in ("ApiError", "AuthError")


def _is_api_error(error):
    """True when the error is an ApiError (a route error, not an
    auth error): only those can mean the folder does not exist."""
    try:
        import dropbox
        if isinstance(error, dropbox.exceptions.ApiError):
            return True
    except ImportError:
        pass
    return error.__class__.__name__ == "ApiError"


def _is_not_found(error):
    """True when the error means the folder does not exist.

    The real SDK error carries the route error structured: a
    ListFolderError whose path lookup is not_found. The fake
    client in the tests raises a stand-in with the route error
    as a string, so the substring check covers that shape.
    """
    if not _is_api_error(error):
        return False
    route_error = getattr(error, "error", None)
    is_path = getattr(route_error, "is_path", None) \
        if route_error is not None else None
    get_path = getattr(route_error, "get_path", None) \
        if route_error is not None else None
    if callable(is_path) and callable(get_path):
        try:
            if is_path():
                lookup = get_path()
                is_not_found = getattr(lookup, "is_not_found", None)
                if callable(is_not_found):
                    return bool(is_not_found())
        except Exception:
            pass
        # The route error is structured and did not say
        # not_found: trust it, do not guess from the text.
        return False
    return "not_found" in str(error)


def list_files(client, folder):
    """List every file under a Dropbox folder, recursively.

    Returns the full Dropbox paths, sorted, files only — the same
    list the local SEARCH prints, but from Dropbox. Follows
    pagination. Returns None when the folder does not exist, so the
    caller can say so the way the local SEARCH does. A Dropbox API
    error becomes an OSError, so the runtime's existing failure
    path handles it: the decision line already said allowed, and
    the outcome line says failed.
    """
    found = []
    # Dropbox wants "" for the app-folder root, not "/": a root
    # SEARCH with "/" fails as malformed_path.
    sdk_folder = "" if folder == "/" else folder
    try:
        result = client.files_list_folder(sdk_folder, recursive=True)
        while True:
            for entry in result.entries:
                if _is_file(entry):
                    found.append(entry.path_display)
            if not result.has_more:
                break
            result = client.files_list_folder_continue(result.cursor)
    except Exception as error:
        if not _is_dropbox_error(error):
            raise
        if _is_not_found(error):
            return None
        raise OSError(str(error))
    return sorted(found)


def build_client():
    """Build a Dropbox client from the token in the environment.

    Returns (client, error): client is a dropbox.Dropbox object, or
    None when the token is missing or the SDK is not installed, with
    error saying what to do. The token is never printed or logged.
    """
    token = os.environ.get(TOKEN_ENV)
    if not token:
        return None, (f"set {TOKEN_ENV} to a Dropbox access token "
                      f"for a dedicated test folder")
    try:
        import dropbox
    except ImportError:
        return None, ("the Dropbox SDK is not installed — "
                      "run: pip install dropbox")
    return dropbox.Dropbox(token), None
