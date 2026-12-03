#!/usr/bin/env python3
"""MCP adapter for the HNIC toy runtime: SEARCH and READ only.

This module is the second real adapter: it lets SEARCH and READ run
against an MCP server instead of a folder on the local disk or a
Dropbox folder. The policy check still runs first, in hnic.py,
before anything here is called — a denied SEARCH or READ never
reaches the server. There are no write calls in this module at all:
no send, no create, no delete, no move. SEARCH and READ are the
only verbs it serves, and both only read.

The adapter is generic: it speaks MCP (JSON-RPC 2.0 over HTTP) to
any MCP server, and it is not tied to one vendor. It finds the
tools it needs by name — HNIC_MCP_SEARCH_TOOL (default
"search_files") and HNIC_MCP_READ_TOOL (default "read_file") — and
calls them with one argument, {"path": ...}. The server's search
tool must answer with a JSON list of file paths, or an object with
a "files" list; the read tool must answer with the file's content
as text. A server whose tools do not match that shape cannot be
used through this adapter; that is a deliberate limit of the toy,
not a claim about MCP.

The server URL and auth come from environment variables only, and
are never stored: HNIC_MCP_URL (required) and HNIC_MCP_AUTH
(optional bearer token, sent as an Authorization header). Nothing
in this module prints the URL's credentials or the token, logs
them, or writes them anywhere. The standard library is all it
needs: urllib for HTTP, no extra dependency.

Two honest limits, stated here. First, Google's Workspace
MCP servers speak their own tool shapes — Gmail's
search_threads and get_thread, Drive's search_files and
read_file_content — so reaching Workspace data through this
adapter needs the mapping in google_mcp_mapping.py: set
HNIC_MCP_PROFILE=google-drive or google-gmail, and the
adapter calls Google's tools with Google's arguments. Live
use also needs an agentic OAuth client flagged for
AI-powered agents. Live verification against Google's servers
is pending a token from Jafar: this adapter has never been
run against a Google server, and no live Google connection
is attempted anywhere in the tests.
Second, the adapter holds no token of its own: the bearer token
comes from the environment of the process that runs the toy, the
way the Dropbox token does. Serving it from the credential holder
is a later step, not this one.
"""
import json
import os
import urllib.error
import urllib.request

URL_ENV = "HNIC_MCP_URL"
AUTH_ENV = "HNIC_MCP_AUTH"
SEARCH_TOOL_ENV = "HNIC_MCP_SEARCH_TOOL"
READ_TOOL_ENV = "HNIC_MCP_READ_TOOL"
PROFILE_ENV = "HNIC_MCP_PROFILE"

DEFAULT_SEARCH_TOOL = "search_files"
DEFAULT_READ_TOOL = "read_file"

PROTOCOL_VERSION = "2024-11-05"


def resolve_mcp_path(root, path):
    """Resolve a written path against an MCP root, once.

    Mirrors dropbox_adapter.resolve_dropbox_path, but for MCP
    paths: no symlinks, no local disk, just ".." that cannot climb
    above the root. Returns the server path ("/clients"), or None
    when the path climbs out of the root.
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


class MCPClient:
    """One MCP server: its URL, its auth header, and the tools it
    offers. The auth token is held here in memory only, for the
    lifetime of the run, and never written anywhere."""

    def __init__(self, url, auth, search_tool, read_tool, tools,
                 profile=None):
        self.url = url
        self.auth = auth
        self.search_tool = search_tool
        self.read_tool = read_tool
        self.tools = tools
        self.profile = profile
        self.session_id = None
        self._next_id = 1

    def headers(self):
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if self.auth:
            headers["Authorization"] = f"Bearer {self.auth}"
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        return headers


def _decode_response(body, content_type):
    """Parse an MCP HTTP answer: plain JSON, or a stream of
    server-sent events. Returns the JSON-RPC object. An SSE answer
    carries one JSON-RPC message per "data:" line; the last one
    that is a response (it has "result" or "error") is the answer.
    """
    text = body.decode("utf-8", "replace")
    if content_type and "text/event-stream" in content_type:
        answer = None
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            try:
                message = json.loads(line[len("data:"):].strip())
            except ValueError:
                continue
            if isinstance(message, dict) and (
                    "result" in message or "error" in message):
                answer = message
        if answer is None:
            raise ValueError("no JSON-RPC response in the stream")
        return answer
    return json.loads(text)


def _rpc(client, method, params):
    """One JSON-RPC call: POST, read the answer, return the result.

    A JSON-RPC error becomes an OSError carrying the server's
    message, so the runtime logs a failed outcome instead of a
    traceback after the decision line. An HTTP failure or a
    connection failure becomes an OSError too. Nothing in any
    error carries the auth token.
    """
    call_id = client._next_id
    client._next_id += 1
    payload = {"jsonrpc": "2.0", "id": call_id,
               "method": method, "params": params}
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        client.url, data=data, headers=client.headers(),
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            session = reply.headers.get("Mcp-Session-Id")
            if session:
                client.session_id = session
            body = reply.read()
            content_type = reply.headers.get("Content-Type", "")
    except urllib.error.HTTPError as error:
        message = None
        try:
            body = error.read()
            parsed = json.loads(body.decode("utf-8", "replace"))
            if isinstance(parsed, dict) and "error" in parsed:
                message = _error_message(parsed["error"])
        except ValueError:
            message = None
        if message is not None:
            raise OSError(message)
        raise OSError(f"MCP server returned HTTP {error.code}")
    except urllib.error.URLError as error:
        raise OSError(f"cannot reach MCP server: {error.reason}")
    try:
        answer = _decode_response(body, content_type)
    except ValueError:
        raise OSError("MCP server gave an unreadable answer")
    if not isinstance(answer, dict) or ("result" not in answer
                                        and "error" not in answer):
        raise OSError("MCP server gave an unreadable answer")
    if "error" in answer:
        raise OSError(_error_message(answer["error"]))
    return answer["result"]


def _error_message(error):
    """The message of a JSON-RPC error, as plain text."""
    if isinstance(error, dict):
        return str(error.get("message", error))
    return str(error)


def _notify(client, method, params):
    """One JSON-RPC notification: sent, no answer expected.

    A notification gets a 202 with an empty body; anything else
    is ignored too — a failed notification must not fail the run.
    """
    payload = {"jsonrpc": "2.0", "method": method, "params": params}
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        client.url, data=data, headers=client.headers(),
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30):
            pass
    except Exception:
        pass


def _tool_text(result):
    """The text of a tools/call answer: the content blocks joined.

    MCP answers a tool call with a list of content blocks; this
    adapter only reads text blocks, and joins them in order.
    """
    if not isinstance(result, dict):
        raise OSError("MCP server gave an unreadable answer")
    blocks = result.get("content", [])
    texts = [block.get("text", "") for block in blocks
             if isinstance(block, dict)
             and block.get("type") == "text"]
    return "\n".join(texts)


def _is_not_found(error):
    """True when the error says the path does not exist."""
    return "not_found" in str(error).lower()


def list_files(client, folder):
    """List every file under an MCP folder.

    Returns the file paths, sorted — the same list the local
    SEARCH prints, but from the server. Returns None when the
    folder does not exist, so the caller can say so the way the
    local SEARCH does. Any other failure becomes an OSError, so
    the runtime's existing failure path handles it.

    When the client carries a Google profile (see
    google_mcp_mapping.py), the search is the profile's: it
    translates the folder into Google's tool calls, and the
    generic path below is not used.
    """
    if getattr(client, "profile", None) is not None:
        return client.profile.search(client, folder)
    try:
        result = _rpc(client, "tools/call",
                      {"name": client.search_tool,
                       "arguments": {"path": folder}})
    except OSError as error:
        if _is_not_found(error):
            return None
        raise
    text = _tool_text(result)
    try:
        parsed = json.loads(text)
    except ValueError:
        raise OSError("search tool gave an unreadable answer")
    if isinstance(parsed, dict) and "files" in parsed:
        parsed = parsed["files"]
    if not isinstance(parsed, list) or not all(
            isinstance(item, str) for item in parsed):
        raise OSError("search tool gave an unreadable answer")
    return sorted(parsed)


def read_file(client, path):
    """Read one file through the MCP server, as text.

    Returns the file's content. A missing file raises OSError
    "file not found", so the runtime logs a failed outcome the
    way the local READ does; any other failure becomes an OSError
    carrying the server's message.

    When the client carries a Google profile (see
    google_mcp_mapping.py), the read is the profile's: it
    translates the path into Google's tool calls, and the
    generic path below is not used.
    """
    if getattr(client, "profile", None) is not None:
        return client.profile.read(client, path)
    try:
        result = _rpc(client, "tools/call",
                      {"name": client.read_tool,
                       "arguments": {"path": path}})
    except OSError as error:
        if _is_not_found(error):
            raise OSError("file not found")
        raise
    text = _tool_text(result)
    try:
        parsed = json.loads(text)
    except ValueError:
        return text
    if isinstance(parsed, str):
        return parsed
    if isinstance(parsed, dict):
        for key in ("content", "text"):
            if isinstance(parsed.get(key), str):
                return parsed[key]
    return text


def build_client():
    """Build an MCP client from the environment.

    Returns (client, error): client is an MCPClient, or None when
    the server URL is missing or the server cannot be reached or
    does not offer the tools this adapter calls, with error saying
    what to do. The URL and auth come from the environment only;
    neither is printed or logged.

    HNIC_MCP_PROFILE picks a Google profile from
    google_mcp_mapping.py (google-drive, google-gmail, or the
    google alias for Drive): the profile supplies the server
    URL and the tool names when the matching variables are not
    set. Without a profile, the generic defaults apply and the
    URL is required.
    """
    profile = None
    profile_name = os.environ.get(PROFILE_ENV)
    if profile_name:
        import google_mcp_mapping
        profile = google_mcp_mapping.PROFILES.get(profile_name)
        if profile is None:
            known = ", ".join(
                sorted(google_mcp_mapping.PROFILES))
            return None, (f"unknown MCP profile {profile_name!r}: "
                          f"known profiles are {known}")
    url = os.environ.get(URL_ENV)
    if not url and profile is not None:
        url = profile.default_url
    if not url:
        return None, (f"set {URL_ENV} to an MCP server URL")
    auth = os.environ.get(AUTH_ENV)
    search_tool = os.environ.get(SEARCH_TOOL_ENV) \
        or (profile.search_tool if profile is not None
            else DEFAULT_SEARCH_TOOL)
    read_tool = os.environ.get(READ_TOOL_ENV) \
        or (profile.read_tool if profile is not None
            else DEFAULT_READ_TOOL)
    client = MCPClient(url, auth, search_tool, read_tool, set(),
                       profile)
    try:
        _rpc(client, "initialize",
             {"protocolVersion": PROTOCOL_VERSION,
              "capabilities": {},
              "clientInfo": {"name": "hnic-toy", "version": "0.1"}})
        _notify(client, "notifications/initialized", {})
        listed = _rpc(client, "tools/list", {})
    except OSError as error:
        return None, f"cannot reach MCP server: {error}"
    tools = set()
    if isinstance(listed, dict):
        for tool in listed.get("tools", []):
            if isinstance(tool, dict) and "name" in tool:
                tools.add(tool["name"])
    missing = [name for name in (search_tool, read_tool)
               if name not in tools]
    if missing:
        return None, ("MCP server does not offer the tools this "
                      f"adapter calls: {', '.join(missing)}")
    client.tools = tools
    return client, None
