#!/usr/bin/env python3
"""Google Workspace MCP mapping for the HNIC toy runtime.

Google runs one MCP server per Workspace product, each at its
own URL, and its tools are Gmail- and Drive-shaped — not the
search_files / read_file shape the generic adapter calls. This
module is the translation between the two: it turns an HNIC
SEARCH or READ into the Google tool calls that answer it, and
turns Google's answers back into the file paths and text the
toy prints. The policy check still runs first, in hnic.py,
before anything here is called — a denied SEARCH or READ never
reaches a Google server. Read-only, like the rest of the toy:
SEARCH and READ are the only verbs mapped. No send, no create,
no delete, no move, no label change — the write tools Google
lists are never called from here.

Endpoints, from Google's own MCP reference pages (read Dec 3,
2026; developers.google.com, Workspace MCP reference):
  Gmail: https://gmailmcp.googleapis.com/mcp/v1
  Drive: https://drivemcp.googleapis.com/mcp/v1
Each server also offers a /mcp/v1self fallback toolset, which
omits the tools that need interactive approval (Gmail's send,
reply and forward; Drive's list_shared_drives, request_access
and upload_file_revision). This mapping uses the primary /mcp/v1
endpoints only, and only their read tools.

The mapping, tool by tool (names and inputs as Google's
reference pages state them):
  Drive SEARCH  SEARCH files IN /clients
      -> search_files {"query": "title = 'clients' and
          mimeType = 'application/vnd.google-apps.folder' and
          parentId = 'root'"} to resolve the folder, one segment
          at a time from 'root' (My Drive), then
          search_files {"query": "parentId = '<folderId>'"} per
          folder, walking down, files only, full paths back.
  Drive READ    READ /clients/contract.txt
      -> the same folder walk, then search_files
          {"query": "title = 'contract.txt' and
          parentId = '<folderId>'"} for the file id, then
          read_file_content {"fileId": "<id>"}; the answer's
          fileContent is the text. read_file_content only
          returns a text representation for the mime types
          Google lists (Docs, Sheets, Slides, PDF, Office,
          plain text, images, video with a transcript); for
          anything else its fileContent may come back empty.
  Gmail SEARCH  SEARCH files IN /in:inbox
      -> search_threads {"query": "in:inbox", "view":
          "THREAD_VIEW_IDS_ONLY"}; threads come back as paths
          /<threadId>. Gmail has no folders, so the path after
          the slash IS the query, in Gmail search syntax:
          SEARCH IN / lists all threads (no query sent),
          SEARCH IN /subject:invoice searches subjects.
  Gmail READ    READ /<threadId>
      -> get_thread {"threadId": "<id>", "messageFormat":
          "PLAIN_TEXT"}; the answer is the thread's messages
          joined, each with sender, subject, date and plain
          text body. A single message is not addressable here:
          READ on Gmail always reads the whole thread.

Auth, from Google's configure guide: OAuth 2.0, with an
AI-agent OAuth 2.0 client — "Use this client for an AI-powered
agent" must be selected when the client is created. Read scopes
are enough for this mapping: gmail.readonly for Gmail,
drive.readonly for Drive. The bearer token comes from the
environment (HNIC_MCP_AUTH), the way the Dropbox token does;
nothing here prints it, logs it, or writes it anywhere.

Profiles, chosen by HNIC_MCP_PROFILE (see mcp_adapter):
  google-drive   Drive, at drivemcp.googleapis.com/mcp/v1
  google-gmail   Gmail, at gmailmcp.googleapis.com/mcp/v1
  google         alias for google-drive: Drive is the
                 file-shaped product, and the toy's verbs are
                 file-shaped, so the bare name means Drive.
An explicit HNIC_MCP_URL beats the profile's default URL, and
explicit HNIC_MCP_SEARCH_TOOL / HNIC_MCP_READ_TOOL beat the
profile's tool names — but overriding the tool names breaks
the argument shapes this mapping builds, so do it only if you
know the server's tools take the same arguments.

One honest limit, stated here: this mapping has been run
against a fake Google-shaped server in the test suite, never
against Google's servers. Live verification is pending a token
from Jafar, and no live Google connection is attempted anywhere
in the tests.
"""
import json

GMAIL_URL = "https://gmailmcp.googleapis.com/mcp/v1"
DRIVE_URL = "https://drivemcp.googleapis.com/mcp/v1"

FOLDER_MIME = "application/vnd.google-apps.folder"


def _tool_json(client, name, arguments):
    """One Google tool call, answered as a JSON object.

    The transport is the generic adapter's: a JSON-RPC
    tools/call over HTTP, answered as text blocks joined. A
    server error raises OSError there, the way the generic
    adapter raises it; an answer that is not JSON is an
    OSError here, so the runtime logs a failed outcome
    instead of a traceback.
    """
    import mcp_adapter
    result = mcp_adapter._rpc(client, "tools/call",
                              {"name": name, "arguments": arguments})
    text = mcp_adapter._tool_text(result)
    try:
        parsed = json.loads(text)
    except ValueError:
        raise OSError(f"{name} gave an unreadable answer")
    if not isinstance(parsed, dict):
        raise OSError(f"{name} gave an unreadable answer")
    return parsed


def _is_not_found(error):
    """True when the error says the thing does not exist."""
    return "not_found" in str(error).lower()


def _q(value):
    """A string value inside a Drive query: single quotes in
    the value are escaped the way Drive's query language asks,
    as \\'."""
    return value.replace("'", "\\'")


# --- Drive ---

def _drive_resolve_folders(client, segments):
    """Walk folder segments to a Drive folder id.

    Starts at 'root' (My Drive) and finds each segment by
    title, as a folder, under the parent just found. Returns
    the folder id, or None when any segment is not a folder
    under its parent. The first match wins: Drive allows two
    folders with the same title under one parent, and the toy
    takes the first, the way it takes the first rule that
    decides.
    """
    parent = "root"
    for segment in segments:
        query = (f"title = '{_q(segment)}' and "
                 f"mimeType = '{FOLDER_MIME}' and "
                 f"parentId = '{parent}'")
        found = _tool_json(client, "search_files", {"query": query})
        folders = [entry for entry in found.get("files", [])
                   if entry.get("mimeType") == FOLDER_MIME]
        if not folders:
            return None
        parent = folders[0]["id"]
    return parent


def _drive_walk(client, folder_id, prefix):
    """List files under a Drive folder, recursively, as paths.

    One search_files call per folder, direct children only
    (parentId = '<id>'), descending into subfolders so the
    paths come back whole — the same shape the local walk and
    the Dropbox adapter return. Folders themselves are not
    listed, only the files under them.
    """
    found = _tool_json(client, "search_files",
                       {"query": f"parentId = '{folder_id}'"})
    paths = []
    entries = sorted(found.get("files", []),
                     key=lambda entry: entry.get("title", ""))
    for entry in entries:
        title = entry.get("title")
        if not title or entry.get("trashed"):
            continue
        path = prefix.rstrip("/") + "/" + title
        if entry.get("mimeType") == FOLDER_MIME:
            paths.extend(_drive_walk(client, entry["id"], path))
        else:
            paths.append(path)
    return paths


def _drive_search(client, folder):
    """SEARCH over Drive: list the files under an HNIC folder.

    Returns the file paths, sorted, or None when the folder
    does not resolve to a Drive folder. A server error that
    says not found is the same answer; any other failure
    raises, the way the generic adapter raises it.
    """
    try:
        segments = [p for p in folder.strip("/").split("/") if p]
        folder_id = _drive_resolve_folders(client, segments)
        if folder_id is None:
            return None
        return sorted(_drive_walk(client, folder_id, folder))
    except OSError as error:
        if _is_not_found(error):
            return None
        raise


def _drive_find_file(client, path):
    """Resolve an HNIC file path to a Drive file id.

    Walks the folder segments, then finds the file by title
    under the last folder. Returns the id, or None when the
    file is not there.
    """
    parts = [p for p in path.strip("/").split("/") if p]
    if not parts:
        return None
    parent = _drive_resolve_folders(client, parts[:-1])
    if parent is None:
        return None
    found = _tool_json(
        client, "search_files",
        {"query": f"title = '{_q(parts[-1])}' and "
                  f"parentId = '{parent}'"})
    files = [entry for entry in found.get("files", [])
             if entry.get("mimeType") != FOLDER_MIME]
    if not files:
        return None
    return files[0]["id"]


def _drive_read(client, path):
    """READ a Drive file: its text, through read_file_content.

    Raises OSError "file not found" when the path does not
    resolve to a Drive file, so the runtime logs it the way
    the local READ does.
    """
    try:
        file_id = _drive_find_file(client, path)
        if file_id is None:
            raise OSError("file not found")
        found = _tool_json(client, "read_file_content",
                           {"fileId": file_id})
    except OSError as error:
        if _is_not_found(error):
            raise OSError("file not found")
        raise
    return found.get("fileContent", "")


# --- Gmail ---

def _gmail_search(client, folder):
    """SEARCH over Gmail: threads as paths.

    Gmail has no folders, so the path after the slash IS the
    query, in Gmail search syntax: SEARCH IN / lists all
    threads, SEARCH IN /in:inbox lists the inbox, SEARCH IN
    /subject:invoice searches subjects. Threads come back as
    /<threadId>, the address a Gmail READ takes. Only the ids
    are asked for (THREAD_VIEW_IDS_ONLY): the search lists,
    it does not read bodies.
    """
    query = folder.strip("/").strip()
    arguments = {"view": "THREAD_VIEW_IDS_ONLY"}
    if query:
        arguments["query"] = query
    found = _tool_json(client, "search_threads", arguments)
    threads = found.get("threads", [])
    return sorted("/" + thread["id"] for thread in threads
                  if thread.get("id"))


def _gmail_read(client, path):
    """READ a Gmail thread: its messages, as plain text.

    The path is the thread id. get_thread returns the
    thread's messages in PLAIN_TEXT; each one is printed
    with sender, subject and date above its body. A single
    message is not addressable here: READ on Gmail always
    reads the whole thread.
    """
    thread_id = path.strip("/").strip()
    if not thread_id or "/" in thread_id:
        raise OSError("file not found")
    try:
        found = _tool_json(client, "get_thread",
                           {"threadId": thread_id,
                            "messageFormat": "PLAIN_TEXT"})
    except OSError as error:
        if _is_not_found(error):
            raise OSError("file not found")
        raise
    parts = []
    for message in found.get("messages", []):
        head = []
        for key, label in (("sender", "From"),
                           ("subject", "Subject"),
                           ("date", "Date")):
            if message.get(key):
                head.append(f"{label}: {message[key]}")
        body = message.get("plaintextBody", "")
        parts.append("\n".join(head + ["", body]))
    return "\n\n".join(parts)


class GoogleProfile:
    """One Google product's mapping: its server, its tools,
    and how HNIC SEARCH and READ translate into them."""

    def __init__(self, name, default_url, search_tool, read_tool,
                 search, read):
        self.name = name
        self.default_url = default_url
        self.search_tool = search_tool
        self.read_tool = read_tool
        self.search = search
        self.read = read


PROFILES = {
    "google-drive": GoogleProfile(
        "google-drive", DRIVE_URL,
        "search_files", "read_file_content",
        _drive_search, _drive_read),
    "google-gmail": GoogleProfile(
        "google-gmail", GMAIL_URL,
        "search_threads", "get_thread",
        _gmail_search, _gmail_read),
}

# The bare name means Drive: Drive is the file-shaped
# product, and the toy's verbs are file-shaped.
PROFILES["google"] = PROFILES["google-drive"]
