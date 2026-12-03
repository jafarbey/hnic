#!/usr/bin/env python3
"""HNIC toy runtime — the first runnable piece of the language.

HNIC (Human-Negotiated Intelligence Control) is a small human-readable
language for governed file access by AI agents under human oversight.
This file is a toy, not a product. It reads two plain-text inputs — a
policy file written in HNIC, and a script of statements — checks every
statement against the policy BEFORE acting, and keeps an audit trail.

The "agent" here is only the script of statements. It never touches
files directly. The runtime owns access to the folder and carries out
the allowed work itself. That is the credential-brokering shape: the
agent holds no token, the runtime holds it, and the only road to the
files runs through the rules.

Usage:
    python3 hnic.py --policy examples/policy.hnic \
                    --script examples/demo.hnic \
                    --root test-folder --auto-approve --execute

    python3 hnic.py --read-log audit.log

By default the runtime runs DRY: it checks the policy, prints the
decision and what it would do, and logs it as dry-run, but it changes
nothing. Add --execute to actually perform the allowed actions. The
examples in the book run read-only unless the reader says otherwise,
and this is how the toy keeps that promise. SEARCH and READ still run
in a dry run, because they change nothing; COPY, MOVE, DELETE, RENAME
and SHARE are only described, never done.

--read-log takes only a log path: it reads a JSON-lines audit log
and prints it back in plain words, one sentence per line, so a
non-engineer can read what happened without reading JSON. It
changes nothing.

Paths are resolved ONCE, with realpath, against the real root folder,
and that same resolved path is used for both the policy check and the
action. A path that escapes the root — through ".." or through a
symlink — is denied, never acted on.

Policy lines (one rule per line, plain words):
    ALLOW SEARCH files IN /clients
    ALLOW READ IN /clients
    DENY DELETE
    DENY READ IN /finance
    REQUIRE approval BEFORE SHARE
    REQUIRE approval BEFORE COPY IN /clients

Script lines (one statement per line, plain words):
    SEARCH files IN /clients
    READ /clients/contract-bartow.txt
    SHARE /clients/contract-bartow.txt WITH Mara Voss
    COPY /clients/contract-bartow.txt TO /shared
    MOVE /clients/contract-bartow.txt TO /archive
    DELETE /clients/contract-bartow.txt
    RENAME /clients/contract-bartow.txt TO contract-bartow-v2.txt
    REQUIRE approval
    SUMMARIZE /clients/contract-bartow.txt
    EXTRACT /clients/contract-bartow.txt

Decision order for every statement:
    1. A matching DENY rule refuses it.
    2. Every folder the statement touches must match an ALLOW
       rule. Silence is not permission — a statement with no
       ALLOW rule is refused here, before anyone is asked, so a
       human is never asked to approve what the policy would
       refuse anyway.
    3. A matching REQUIRE rule stops and asks a human.
    4. Approved, or allowed outright, when every pair passed.

COPY and MOVE are checked twice: once for the folder the file comes
from, once for the folder it goes to. RENAME is checked for the folder
the file sits in and the folder the new name lands in.

The audit trail is one JSON object per line. The first line for a
statement is the decision, written BEFORE the action runs, so a
crash still leaves the record of what was decided. After an
allowed or approved statement is handled, a second line records
the outcome: "done", "recorded-not-sent" for a SHARE (there is
no adapter yet, so a share is recorded and nothing leaves the
machine), "failed: <error>" when the action raised, or
"not-done-no-model" for SUMMARIZE and EXTRACT (the decision was
allowed, but the model is not here, so nothing was done).
Denied, dry-run, and needs-approval decisions get no outcome
line — nothing was attempted. The one exception is a statement
that needs a model: nothing was done, and the outcome line says
so. Each line names the verb,
the resolved path actually touched (and the destination for
COPY, MOVE, and RENAME), the recipient for SHARE; the decision
line also names the decision and the approver. JSON escaping is
what keeps the record honest: a path containing " | " or quotes
is just string content, never a new column. An approval is
recorded with the name of the person who approved it
(--approver, or the login name when not given); --auto-approve
records "auto" in the approver field, because no human approved
anything.

Every audit line also carries a hash chaining it to the line
before it, and a fingerprint of the file it touches, when it
touches a local file. The hash of a line covers all its other
fields plus the previous line's hash, so changing any line after
the fact breaks the chain at that line. --verify-log replays the
chain and says where it breaks, or confirms it is intact. The
fingerprint is a snapshot of the file's content as it stood when
the decision was made; it is not re-checked later, because a
file may legitimately change after the action.

COPY, MOVE, and RENAME refuse when the destination already exists:
overwriting is a backdoor delete, and this toy never overwrites.
Policy matching ignores case, so a rule written for /finance also
catches /FINANCE. Paths may be quoted when they contain spaces.

SUMMARIZE and EXTRACT are stubs: they print that they need a language
model behind them and do not pretend to work.
"""

import argparse
import getpass
import hashlib
import json
import os
import shlex
import shutil
import socket
import sys
import tempfile
from datetime import datetime
from types import SimpleNamespace
from urllib.parse import urlparse

import dropbox_adapter
import mcp_adapter

# Verbs the language knows. SEARCH takes "files" as its object;
# the rest take a file path.
VERBS = {
    "SEARCH", "READ", "SHARE", "COPY", "MOVE",
    "DELETE", "RENAME", "SUMMARIZE", "EXTRACT",
}

# Verbs that need a language model behind them. The toy has none.
NEEDS_MODEL = {"SUMMARIZE", "EXTRACT"}

# Verbs that change something. In a dry run they are only described.
MUTATING = {"SHARE", "COPY", "MOVE", "DELETE", "RENAME"}


def clean_path(text):
    """Turn a written path like /clients/x.txt into a plain relative path."""
    return text.strip().strip("/")


def inside(child, parent):
    """True when folder `child` is `parent` itself or under it.

    Matching ignores case, so a rule written for /finance also
    catches /FINANCE on a case-insensitive filesystem. The action
    itself still uses the real resolved path from the disk."""
    parent = (parent.rstrip("/") or "/").lower()
    child = (child.rstrip("/") or "/").lower()
    if parent == "/":
        return True
    return child == parent or child.startswith(parent + "/")


class Rule:
    """One policy line: ALLOW, DENY, or REQUIRE, for a verb, in a folder."""

    def __init__(self, kind, verb, folder):
        self.kind = kind      # "ALLOW", "DENY", or "REQUIRE"
        self.verb = verb      # e.g. "SHARE"
        self.folder = folder  # e.g. "/clients", or None for everywhere

    def matches(self, verb, folder):
        if self.verb != verb:
            return False
        if self.folder is None:
            return True
        return inside(folder, self.folder)

    def __str__(self):
        where = f" IN {self.folder}" if self.folder else ""
        if self.kind == "REQUIRE":
            return f"REQUIRE approval BEFORE {self.verb}{where}"
        return f"{self.kind} {self.verb}{where}"


def parse_policy(path):
    """Read a policy file into a list of Rules.

    A malformed line fails closed with a clear one-line error, never
    a traceback: the policy is the safety core, so a half-read
    policy must not run. Paths may be quoted when they contain
    spaces; unquoted lines work exactly as before.
    """
    rules = []
    with open(path) as f:
        for number, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                words = shlex.split(line)
            except ValueError:
                die(f"{path}:{number}: unbalanced quote")
            if not words:
                die(f"{path}:{number}: empty rule")
            head = words[0].upper()
            if head == "ALLOW" or head == "DENY":
                # ALLOW SEARCH files IN /clients  |  DENY DELETE
                if len(words) < 2:
                    die(f"{path}:{number}: expected "
                        f"'{head} <verb> [IN <folder>]'")
                verb = words[1].upper()
                folder = None
                if len(words) > 2 and words[2].upper() == "IN":
                    if len(words) < 4:
                        die(f"{path}:{number}: expected "
                            f"'{head} {verb} IN <folder>'")
                    folder = "/" + clean_path(words[3])
                elif len(words) > 2 and words[2].upper() == "FILES":
                    if len(words) > 3 and words[3].upper() == "IN":
                        if len(words) < 5:
                            die(f"{path}:{number}: expected "
                                f"'{head} {verb} files IN <folder>'")
                        folder = "/" + clean_path(words[4])
                if verb not in VERBS:
                    die(f"{path}:{number}: unknown verb {verb!r}")
                rules.append(Rule(head, verb, folder))
            elif head == "REQUIRE":
                # REQUIRE approval BEFORE SHARE  |  ... BEFORE COPY IN /clients
                if len(words) < 4 or words[1].upper() != "APPROVAL" \
                        or words[2].upper() != "BEFORE":
                    die(f"{path}:{number}: expected "
                        f"'REQUIRE approval BEFORE <verb>'")
                verb = words[3].upper()
                folder = None
                if len(words) > 4 and words[4].upper() == "IN":
                    if len(words) < 6:
                        die(f"{path}:{number}: expected "
                            f"'REQUIRE approval BEFORE {verb} "
                            f"IN <folder>'")
                    folder = "/" + clean_path(words[5])
                if verb not in VERBS:
                    die(f"{path}:{number}: unknown verb {verb!r}")
                rules.append(Rule("REQUIRE", verb, folder))
            else:
                die(f"{path}:{number}: line must start with "
                    f"ALLOW, DENY, or REQUIRE")
    return rules


class Statement:
    """One script line: a verb and the words that follow it."""

    def __init__(self, raw, verb, args, error=None):
        self.raw = raw    # the line as written, for the audit trail
        self.verb = verb
        self.args = args  # the remaining words, split
        self.error = error  # set when the line could not be parsed

    def target_folder(self):
        """The folder a SEARCH statement names, as written."""
        if "IN" in [w.upper() for w in self.args]:
            idx = [w.upper() for w in self.args].index("IN")
            return "/" + clean_path(self.args[idx + 1])
        return "/"


def parse_line(line):
    """Parse one script line into a Statement, or None for a blank
    or comment line. Paths may be quoted: READ "/clients/my file.txt"
    works, and unquoted lines work exactly as before. A line with an
    unbalanced quote becomes a Statement carrying an error — it is
    denied when run, never a crash."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    try:
        words = shlex.split(stripped)
    except ValueError:
        return Statement(stripped, "", [], error="unbalanced quote")
    if not words:
        return None
    verb = words[0].upper()
    if verb == "REQUIRE":
        # A bare "REQUIRE approval" line is a checkpoint:
        # stop and ask a human before going on.
        return Statement(stripped, "REQUIRE", [])
    return Statement(stripped, verb, words[1:])


def parse_script(path):
    """Read a script file into a list of Statements.

    A line the language does not know is kept, not rejected: the run
    denies it as an unknown statement and carries on.
    """
    statements = []
    with open(path) as f:
        for raw in f:
            statement = parse_line(raw)
            if statement is not None:
                statements.append(statement)
    return statements


def die(message):
    """Stop the whole run. Only for setup errors: a missing or
    unreadable policy or script file, a malformed policy line, or a
    missing root folder. The policy is the safety core — a half-read
    policy must not run. A bad path or a bad statement in the script
    is denied and the run carries on; that is a decision, not a
    setup error."""
    print(f"hnic: {message}", file=sys.stderr)
    sys.exit(2)


def find_keyword(args, word):
    """Index of `word` in args, matching case-insensitively, or -1."""
    upper = [w.upper() for w in args]
    return upper.index(word) if word in upper else -1


def validate(statement):
    """Return an error string when the statement is incomplete or
    unknown, else None. A bad statement is denied, never a crash."""
    if statement.error is not None:
        return statement.error
    verb, args = statement.verb, statement.args
    if verb == "REQUIRE":
        return None
    if verb not in VERBS:
        return f"unknown statement {verb!r}"
    if verb == "SEARCH":
        idx = find_keyword(args, "IN")
        if idx == len(args) - 1:
            return "SEARCH names IN but no folder follows it"
        return None
    if verb in ("READ", "DELETE", "SUMMARIZE", "EXTRACT"):
        if not args:
            return f"{verb} names no file"
        return None
    if verb == "SHARE":
        if not args:
            return "SHARE names no file"
        idx = find_keyword(args, "WITH")
        if idx < 0 or idx == len(args) - 1:
            return "SHARE needs WITH <person>"
        return None
    if verb in ("COPY", "MOVE", "RENAME"):
        if not args:
            return f"{verb} names no file"
        idx = find_keyword(args, "TO")
        if idx <= 0 or idx == len(args) - 1:
            return f"{verb} needs TO <destination>"
        return None
    return None


def resolve_path(root, path):
    """Resolve a written path once, against the real root folder.

    realpath settles ".." and follows symlinks, so the resolved path
    is the file that would actually be touched. Returns the resolved
    absolute path, or None when it escapes the root.
    """
    joined = os.path.realpath(os.path.join(root, clean_path(path)))
    base = os.path.realpath(root)
    if os.path.commonpath([joined, base]) != base:
        return None
    return joined


def policy_folder(root, resolved, is_folder=False):
    """The folder a resolved path belongs to, for policy matching."""
    rel = os.path.relpath(resolved, root)
    if is_folder:
        return "/" + rel if rel != "." else "/"
    parent = os.path.dirname(rel)
    return "/" + parent if parent else "/"


def resolve_statement(statement, root, backend=None):
    """Resolve every path a statement touches, once.

    Returns (paths, error): paths is {"target": resolved path,
    "dest": resolved destination or None}; error is a string when a
    path escapes the root, else None. The same resolved paths are
    used for the policy check and for the action. When the backend
    is Dropbox, a SEARCH folder resolves against the Dropbox root,
    not the local disk.
    """
    verb, args = statement.verb, statement.args
    paths = {"target": None, "dest": None}
    if verb == "SEARCH":
        folder = statement.target_folder()
        if backend is not None and backend.name == "dropbox":
            resolved = dropbox_adapter.resolve_dropbox_path(
                root, folder)
        elif backend is not None and backend.name == "mcp":
            resolved = mcp_adapter.resolve_mcp_path(root, folder)
        else:
            resolved = resolve_path(root, folder)
        if resolved is None:
            return None, f"folder escapes the folder: {folder!r}"
        paths["target"] = resolved
        return paths, None
    if backend is not None and backend.name == "mcp":
        resolve = mcp_adapter.resolve_mcp_path
    else:
        resolve = resolve_path
    target = resolve(root, args[0])
    if target is None:
        return None, f"path escapes the folder: {args[0]!r}"
    paths["target"] = target
    if verb in ("COPY", "MOVE"):
        dest = resolve(root, args[find_keyword(args, "TO") + 1])
        if dest is None:
            return None, ("destination escapes the folder: "
                          f"{args[find_keyword(args, 'TO') + 1]!r}")
        paths["dest"] = dest
    elif verb == "RENAME":
        new_name = args[find_keyword(args, "TO") + 1]
        dest = resolve(
            root, os.path.join(os.path.dirname(args[0]), new_name))
        if dest is None:
            return None, f"new name escapes the folder: {new_name!r}"
        paths["dest"] = dest
    return paths, None


def destination_file(statement, paths):
    """The full path a COPY, MOVE, or RENAME would write to, or None."""
    if statement.verb in ("COPY", "MOVE"):
        return os.path.join(paths["dest"],
                            os.path.basename(paths["target"]))
    if statement.verb == "RENAME":
        return paths["dest"]
    return None


def rel_display(resolved, root):
    """A resolved path as the audit line shows it: /clients/x.txt."""
    rel = os.path.relpath(resolved, root)
    return "/" + rel if rel != "." else "/"


# The audit trail is a hash chain: every entry carries the hash
# of the entry before it, so a line changed after the fact breaks
# the chain at that line. The first entry chains from GENESIS.
GENESIS_HASH = "0" * 64


def chain_hash(prev_hash, record):
    """SHA-256 of the previous hash plus this entry's fields.

    The hash covers every field of the record except "hash" and
    "prev_hash" themselves, in a canonical order, so the same
    record always hashes the same way. A fingerprint, when the
    record carries one, is covered too — tampering with it breaks
    the chain the same as tampering with any other field.
    """
    content = {key: value for key, value in record.items()
               if key not in ("hash", "prev_hash")}
    canonical = json.dumps(content, sort_keys=True,
                           separators=(",", ":"))
    return hashlib.sha256(
        (prev_hash + canonical).encode("utf-8")).hexdigest()


def file_fingerprint(path):
    """SHA-256 of a file's content, or None when it is not a file.

    Read in chunks, so a large file does not need to fit in
    memory. A folder, a missing file, or an unreadable file has
    no fingerprint.
    """
    if path is None or not os.path.isfile(path):
        return None
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


class AuditLog:
    """One audit trail file, kept as a hash chain.

    Wraps a file handle. write_record adds "prev_hash" and "hash"
    to the record and writes one JSON line; the next record chains
    from this one. open() seeds the chain from the last line of an
    existing file, so a trail appended across runs stays one
    chain: a last line that already carries a hash seeds from it,
    and a last line from before the chain (no hash field) seeds
    from the SHA-256 of that raw line, so the chain still anchors
    to the file's actual content.
    """

    GENESIS = GENESIS_HASH

    def __init__(self, handle, prev_hash=None):
        self.handle = handle
        self.prev_hash = prev_hash if prev_hash is not None \
            else self.GENESIS

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.handle.close()
        return False

    @classmethod
    def open(cls, path):
        """Open an audit file for appending, chaining from its
        last line. A file that does not exist yet starts at
        GENESIS."""
        prev_hash = cls._seed_from(path)
        handle = open(path, "a")
        return cls(handle, prev_hash)

    @staticmethod
    def _seed_from(path):
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                if size == 0:
                    return AuditLog.GENESIS
                step = min(size, 65536)
                f.seek(size - step)
                tail = f.read().decode("utf-8", "replace")
        except OSError:
            return AuditLog.GENESIS
        lines = [line for line in tail.splitlines() if line.strip()]
        if not lines:
            return AuditLog.GENESIS
        last = lines[-1]
        try:
            record = json.loads(last)
        except ValueError:
            return hashlib.sha256(last.encode("utf-8")).hexdigest()
        if isinstance(record, dict) and record.get("hash"):
            return record["hash"]
        return hashlib.sha256(last.encode("utf-8")).hexdigest()

    def write_record(self, record):
        """Add the chain fields and write one JSON line.

        Returns the record as written, so a caller that needs the
        hash can read it back.
        """
        record = dict(record)
        record["prev_hash"] = self.prev_hash
        record["hash"] = chain_hash(self.prev_hash, record)
        self.handle.write(json.dumps(record) + "\n")
        self.handle.flush()
        self.prev_hash = record["hash"]
        return record


def audit_record(statement, paths, root, decision, who,
                 fingerprint=None):
    """One audit line, as a dict to be written as JSON.

    Fields: timestamp, statement (the line as written), verb, path
    (the resolved path actually touched), destination (COPY, MOVE,
    and RENAME only), recipient (SHARE only), decision, approver,
    fingerprint (SHA-256 of the file's content as it stood when
    the decision was made, when the statement touches a local
    file), and the chain fields, added when the record is written.
    JSON escaping is what keeps the record honest: a path holding
    " | " or quotes is string content, never a new column. When
    nothing resolved — a bad statement, a path that escapes the
    folder, a checkpoint — there is no path to record, and the
    statement field is all there is.
    """
    record = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "statement": statement.raw,
        "verb": statement.verb,
        "decision": decision,
        "approver": who or "-",
    }
    if fingerprint is not None:
        record["fingerprint"] = fingerprint
    if paths is not None:
        record["path"] = rel_display(paths["target"], root)
        if statement.verb in ("COPY", "MOVE", "RENAME"):
            dest = destination_file(statement, paths)
            if dest is not None:
                record["destination"] = rel_display(dest, root)
    if statement.verb == "SHARE":
        idx = find_keyword(statement.args, "WITH")
        if 0 <= idx < len(statement.args) - 1:
            record["recipient"] = " ".join(statement.args[idx + 1:])
    return record


def outcome_record(statement, paths, root, outcome,
                   fingerprint=None):
    """One outcome line, as a dict to be written as JSON.

    Written after an allowed or approved action is attempted, so
    the log says what happened, not just what was decided. Fields:
    timestamp, statement (the line as written), verb, outcome,
    path (the resolved path actually touched), destination (COPY,
    MOVE, and RENAME only), recipient (SHARE only), fingerprint
    (the same snapshot the decision line carried for this
    statement), and the chain fields, added when the record is
    written. The path,
    destination, and recipient match the decision line for the
    same statement, so the two lines pair up. Outcome values:
    "done", "recorded-not-sent" (SHARE — no adapter yet),
    "failed: <error>", "not-done-no-model" (SUMMARIZE, EXTRACT).
    """
    record = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "statement": statement.raw,
        "verb": statement.verb,
        "outcome": outcome,
    }
    if fingerprint is not None:
        record["fingerprint"] = fingerprint
    if paths is not None:
        record["path"] = rel_display(paths["target"], root)
        if statement.verb in ("COPY", "MOVE", "RENAME"):
            dest = destination_file(statement, paths)
            if dest is not None:
                record["destination"] = rel_display(dest, root)
    if statement.verb == "SHARE":
        idx = find_keyword(statement.args, "WITH")
        if 0 <= idx < len(statement.args) - 1:
            record["recipient"] = " ".join(statement.args[idx + 1:])
    return record


def check_pairs(statement, paths, root):
    """The (verb, folder) pairs this statement must pass.

    COPY and MOVE are checked for the folder the file comes from and
    the folder it goes to. RENAME is checked for the folder the file
    sits in and the folder the new name lands in.
    """
    verb = statement.verb
    if verb == "SEARCH":
        return [(verb, policy_folder(root, paths["target"],
                                     is_folder=True))]
    pairs = [(verb, policy_folder(root, paths["target"]))]
    if paths["dest"] is not None:
        if verb in ("COPY", "MOVE"):
            pairs.append((verb, policy_folder(root, paths["dest"],
                                              is_folder=True)))
        elif verb == "RENAME":
            pairs.append((verb, policy_folder(root, paths["dest"])))
    return pairs


def folder_closed_for_search(rules, folder):
    """True when a DENY SEARCH rule closes `folder`.

    A search of a parent folder must not list names inside a
    folder the policy closes: DENY wins, so the walk skips the
    folder entirely instead of listing what is under it. The
    folder itself is still searchable when no DENY rule matches
    it — only the closed subfolders are pruned.
    """
    if not rules:
        return False
    outcome, _ = check_pair(rules, "SEARCH", folder)
    return outcome == "deny"


def pair_has_allow(rules, verb, folder):
    """True when some ALLOW rule matches this (verb, folder)."""
    for rule in rules:
        if rule.kind == "ALLOW" and rule.matches(verb, folder):
            return True
    return False


def check_pair(rules, verb, folder):
    """One (verb, folder) check, without asking anyone.

    Returns (outcome, reason): outcome is "deny", "require",
    "allow", or "none" (no rule speaks to it).
    """
    for rule in rules:
        if rule.kind == "DENY" and rule.matches(verb, folder):
            return "deny", f"policy says {rule}"
    for rule in rules:
        if rule.kind == "REQUIRE" and rule.matches(verb, folder):
            return "require", f"policy says {rule}"
    for rule in rules:
        if rule.kind == "ALLOW" and rule.matches(verb, folder):
            return "allow", f"policy says {rule}"
    return "none", "no rule allows it"


def ask_human(statement, auto_approve):
    """Stop and ask a human. Returns True when the human says yes."""
    if auto_approve:
        print("  (auto-approved for the demo)")
        return True
    print(f"  Approval needed before: {statement.raw}")
    try:
        answer = input("  Approve? [y/n] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in ("y", "yes")


def decide(rules, pairs, statement, auto_approve, approver, dry_run):
    """Check the pairs against the policy.

    Returns (decision, reason, approver): decision is "allowed",
    "denied", "approved-by-human", "auto-approved", or, in a dry
    run, "needs-approval" when a human would have been asked.
    Approver is "auto" for an auto-approval, the approver's name
    for a human approval, else None.

    The ALLOW check runs before anyone is asked: an approval
    satisfies the REQUIRE rule, not the ALLOW rule, so a statement
    with no ALLOW rule is refused here, and no human is asked to
    approve what the policy would refuse anyway.
    """
    outcomes = [check_pair(rules, verb, folder)
                for verb, folder in pairs]

    # 1. A matching DENY rule refuses it.
    for outcome, reason in outcomes:
        if outcome == "deny":
            return "denied", reason, None

    # 2. Silence is not permission: every pair needs an ALLOW.
    #    Refused here, before anyone is asked.
    for verb, folder in pairs:
        if not pair_has_allow(rules, verb, folder):
            return "denied", "no rule allows it", None

    # 3. A matching REQUIRE rule stops and asks a human. In a dry
    #    run nothing will happen, so nobody is asked.
    required = [reason for outcome, reason in outcomes
                if outcome == "require"]
    approved = False
    if required:
        if dry_run:
            return "needs-approval", \
                f"would stop and ask a human ({required[0]})", None
        if ask_human(statement, auto_approve):
            approved = True
        else:
            return "denied", "human said no", None

    # 4. Every pair is allowed — and approved, when approval was
    #    required.
    if approved:
        if auto_approve:
            return "auto-approved", \
                f"auto-approved for the demo ({required[0]})", "auto"
        return "approved-by-human", \
            f"human approved ({required[0]})", approver
    return "allowed", outcomes[0][1], None


def decide_checkpoint(statement, auto_approve, approver, dry_run):
    """A bare REQUIRE approval line: stop and ask, or note it."""
    if dry_run:
        return "needs-approval", "would stop and ask a human", None
    if ask_human(statement, auto_approve):
        if auto_approve:
            return "auto-approved", "auto-approved for the demo", \
                "auto"
        return "approved-by-human", "human approved the checkpoint", \
            approver
    return "denied", "human said no", None


def would_do(statement):
    """Plain words for what a mutating statement would do."""
    verb, args = statement.verb, statement.args
    if verb == "SHARE":
        idx = find_keyword(args, "WITH")
        person = " ".join(args[idx + 1:]) \
            if 0 <= idx < len(args) - 1 else "someone"
        return f"share {args[0]} with {person}"
    if verb in ("COPY", "MOVE"):
        idx = find_keyword(args, "TO")
        dest = args[idx + 1] if 0 <= idx < len(args) - 1 else "?"
        action = "copy" if verb == "COPY" else "move"
        return f"{action} {args[0]} to {dest}"
    if verb == "DELETE":
        return f"delete {args[0]}"
    if verb == "RENAME":
        idx = find_keyword(args, "TO")
        new = args[idx + 1] if 0 <= idx < len(args) - 1 else "?"
        return f"rename {args[0]} to {new}"
    return statement.raw.lower()


def _print_remote_search(statement, root, rules, found):
    """Print a remote SEARCH answer: the file paths the server
    listed, as /clients/x.txt lines.

    DENY wins, the same pruning the local walk does: a file under
    a subfolder a DENY SEARCH rule closes is never listed, so a
    search of the parent never shows names the policy says stay
    hidden. The remote path is turned back into a policy path the
    same way the printed line is — rel_display strips the backend
    root — and the file's folder is what is checked. The adapter
    stays policy-free: it only lists, and the decision about what
    may be shown lives here.
    """
    found = [path for path in found
             if not folder_closed_for_search(
                 rules, os.path.dirname(rel_display(path, root)))]
    if not found:
        print(f"  Nothing in {statement.target_folder()}.")
    for path in found:
        print(f"  {rel_display(path, root)}")
    return None


def run_statement(statement, root, paths, backend=None, rules=None):
    """Carry out an allowed statement. Paths are already resolved.

    `rules` is the policy: a SEARCH walk skips any subfolder a
    DENY SEARCH rule closes, so a search of a parent folder never
    lists names the policy says stay hidden.
    """
    verb = statement.verb
    args = statement.args

    if verb == "SEARCH":
        if backend is not None and backend.name == "dropbox":
            if getattr(backend, "holder", None):
                # The token lives in the holder process, not here:
                # this side sends a folder and gets file paths
                # back, and the token never crosses the socket.
                found = holder_list_files(backend.holder,
                                          paths["target"])
            else:
                found = dropbox_adapter.list_files(
                    backend.client, paths["target"])
            if found is None:
                print(f"  Folder {statement.target_folder()} "
                      f"not found.")
                return "folder not found"
            return _print_remote_search(statement, root, rules, found)
        elif backend is not None and backend.name == "mcp":
            # The policy check already ran, in run_one, before
            # this call — a denied SEARCH never reaches the
            # server. The server's answer is a list of paths.
            found = mcp_adapter.list_files(backend.client,
                                           paths["target"])
            if found is None:
                print(f"  Folder {statement.target_folder()} "
                      f"not found.")
                return "folder not found"
            return _print_remote_search(statement, root, rules, found)
        full = paths["target"]
        if not os.path.isdir(full):
            print(f"  Folder {statement.target_folder()} not found.")
            return "folder not found"
        found = []
        for dirpath, dirs, files in os.walk(full):
            # DENY wins: do not descend into a subfolder a DENY
            # SEARCH rule closes, so a search of the parent never
            # lists names the policy says stay hidden.
            dirs[:] = [d for d in dirs
                       if not folder_closed_for_search(
                           rules, "/" + os.path.relpath(
                               os.path.join(dirpath, d), root))]
            for name in sorted(files):
                found.append("/" + os.path.relpath(
                    os.path.join(dirpath, name), root))
        if not found:
            print(f"  Nothing in {statement.target_folder()}.")
        for path in found:
            print(f"  {path}")
        return None

    elif verb == "READ":
        full = paths["target"]
        if backend is not None and backend.name == "mcp":
            # The policy check already ran, in run_one, before
            # this call — a denied READ never reaches the server.
            # A server failure (OSError) is an action error, so
            # the outcome line says failed and the run continues.
            try:
                content = mcp_adapter.read_file(backend.client,
                                                full)
            except OSError as error:
                return str(error)
            print(content.rstrip())
            return None
        if not os.path.isfile(full):
            print(f"  File {args[0]} not found.")
            return "file not found"
        with open(full) as f:
            print(f.read().rstrip())
        return None

    elif verb == "SHARE":
        # No adapters yet: sharing is recorded, nothing is actually sent.
        idx = find_keyword(args, "WITH")
        person = " ".join(args[idx + 1:]) if idx >= 0 else "someone"
        print(f"  Shared {args[0]} with {person} "
              f"(recorded — no adapter yet, nothing was sent).")

    elif verb == "COPY":
        src = paths["target"]
        dest_folder = paths["dest"]
        if not os.path.isfile(src):
            print(f"  File {args[0]} not found.")
            return "file not found"
        os.makedirs(dest_folder, exist_ok=True)
        shutil.copy2(src, os.path.join(dest_folder,
                                       os.path.basename(src)))
        print(f"  Copied {args[0]} to "
              f"{args[find_keyword(args, 'TO') + 1]}.")
        return None

    elif verb == "MOVE":
        src = paths["target"]
        dest_folder = paths["dest"]
        if not os.path.isfile(src):
            print(f"  File {args[0]} not found.")
            return "file not found"
        os.makedirs(dest_folder, exist_ok=True)
        shutil.move(src, os.path.join(dest_folder,
                                      os.path.basename(src)))
        print(f"  Moved {args[0]} to "
              f"{args[find_keyword(args, 'TO') + 1]}.")
        return None

    elif verb == "DELETE":
        full = paths["target"]
        if not os.path.isfile(full):
            print(f"  File {args[0]} not found.")
            return "file not found"
        os.remove(full)
        print(f"  Deleted {args[0]}.")
        return None

    elif verb == "RENAME":
        src = paths["target"]
        new_name = args[find_keyword(args, "TO") + 1]
        if not os.path.isfile(src):
            print(f"  File {args[0]} not found.")
            return "file not found"
        os.rename(src, paths["dest"])
        print(f"  Renamed {args[0]} to {new_name}.")
        return None


def run_one(statement, rules, root, log, execute, auto_approve,
            approver, backend=None):
    """Run one statement: validate, resolve, decide, log, then act.

    The audit line is written BEFORE the action, so a crash still
    leaves the record. Returns the decision as logged. backend is
    None for the local disk, or an object with .name == "dropbox"
    and .client for Dropbox. log is an AuditLog: the decision and
    outcome lines are chained to the lines before them, and a
    local file the statement touches is fingerprinted as it stood
    when the decision was made.
    """
    dry_run = not execute
    print(statement.raw)
    verb = statement.verb
    paths = None

    # A bare REQUIRE approval line is a checkpoint, not an action.
    if verb == "REQUIRE":
        decision, reason, who = decide_checkpoint(
            statement, auto_approve, approver, dry_run)
    else:
        error = validate(statement)
        if error is not None:
            decision, reason, who = "denied", \
                f"incomplete: {error}", None
        elif backend is not None and backend.name == "dropbox" \
                and verb not in ("SEARCH", "REQUIRE"):
            # SEARCH is the only verb the Dropbox adapter serves.
            # Anything else is refused, and the refusal is logged
            # like any other decision — nothing is attempted.
            decision, reason, who = "denied", \
                "not adapted to Dropbox yet — SEARCH only", None
        elif backend is not None and backend.name == "mcp" \
                and verb not in ("SEARCH", "READ", "REQUIRE"):
            # SEARCH and READ are the only verbs the MCP adapter
            # serves. Anything else is refused here, before any
            # call reaches the server.
            decision, reason, who = "denied", \
                "not adapted to MCP yet — SEARCH and READ only", None
        else:
            paths, error = resolve_statement(statement, root, backend)
            if error is not None:
                decision, reason, who = "denied", error, None
            elif verb in ("COPY", "MOVE", "RENAME") and \
                    os.path.lexists(destination_file(statement, paths)):
                # Overwriting is a backdoor delete: refuse it, no
                # exceptions, before any policy question is asked.
                decision, reason, who = "denied", \
                    "destination already exists — refusing " \
                    "to overwrite", None
            else:
                pairs = check_pairs(statement, paths, root)
                decision, reason, who = decide(
                    rules, pairs, statement, auto_approve, approver,
                    dry_run)
    logged = decision if execute else f"dry-run:{decision}"

    # The fingerprint is a snapshot of the file as it stood when
    # the decision was made, so it is taken here, before anything
    # happens, and the same value goes on the decision line and
    # the outcome line for this statement. Only a local file has
    # one: a remote backend has no file on this disk to hash, and
    # a folder has no content to fingerprint.
    fingerprint = None
    if backend is None and paths is not None \
            and paths["target"] is not None:
        fingerprint = file_fingerprint(paths["target"])

    # The decision goes down before anything happens, as one JSON
    # object per line, chained to the line before it. It names the
    # verb, the resolved path actually touched, the recipient for
    # SHARE, the decision, and who approved it — a path holding
    # " | " or quotes cannot forge a column, because JSON escaping
    # keeps it string content.
    log.write_record(audit_record(statement, paths, root,
                                  logged, who, fingerprint))
    print(f"  {logged.upper()} — {reason}")

    # The outcome goes down after the action is attempted, as a
    # second JSON line, so the log says what happened, not just
    # what was decided. Denied, dry-run, and needs-approval
    # decisions get no outcome line — nothing was attempted. The
    # one exception is a statement that needs a model: the
    # decision was allowed, nothing was done, and the outcome
    # line says so.
    outcome = None
    if decision in ("allowed", "approved-by-human", "auto-approved") \
            and verb in NEEDS_MODEL:
        # The model is not here. The decision is already logged
        # as allowed; say what happened, do not fake it.
        print("  Not done — needs a language model behind it; "
              "this toy has none.")
        if execute:
            outcome = "not-done-no-model"
    elif decision in ("allowed", "approved-by-human", "auto-approved") \
            and verb != "REQUIRE":
        # A checkpoint has no action; everything else runs below.
        if dry_run and verb in MUTATING:
            print(f"  Dry run — would {would_do(statement)}; "
                  f"nothing was changed.")
            print("  (Add --execute to actually do it.)")
        else:
            try:
                action_error = run_statement(statement, root, paths,
                                             backend, rules)
            except OSError as error:
                # The decision line already said allowed. Say what
                # failed and carry on with the next statement.
                print(f"  Failed: {error}")
                if execute:
                    outcome = f"failed: {error}"
            else:
                if action_error is not None:
                    # The file was not there: the action failed,
                    # and the record says so, not "done".
                    print(f"  Failed: {action_error}")
                    if execute:
                        outcome = f"failed: {action_error}"
                elif execute:
                    outcome = ("recorded-not-sent"
                               if verb == "SHARE" else "done")
    elif dry_run and decision == "needs-approval" \
            and verb in MUTATING:
        # A dry run never asks, but it still says what would happen.
        print(f"  Dry run — would {would_do(statement)} once a "
              f"human approves it; nothing was changed.")
    if outcome is not None:
        log.write_record(outcome_record(statement, paths, root,
                                        outcome, fingerprint))

    return logged


HOLDER_ENV = "HNIC_CREDENTIAL_HOLDER"
HOLDER_SOCKET_ENV = "HNIC_HOLDER_SOCKET"


def default_holder_socket():
    """Where the credential holder listens, unless told otherwise."""
    return os.path.join(tempfile.gettempdir(), "hnic-holder.sock")


def holder_socket_path(flag_value):
    """Resolve the credential-holder socket path, or None when
    the holder is not enabled.

    The --credential-holder value wins, then the
    HNIC_CREDENTIAL_HOLDER environment variable. A value of "1",
    "true", or "yes" means enabled with the default socket path
    (HNIC_HOLDER_SOCKET, else the temp dir); any other value is
    the socket path itself.
    """
    value = flag_value
    if value is None:
        value = os.environ.get(HOLDER_ENV)
    if value is None:
        return None
    if value.lower() in ("1", "true", "yes"):
        return os.environ.get(HOLDER_SOCKET_ENV) \
            or default_holder_socket()
    return value


def scrub_dropbox_token():
    """Remove the Dropbox token from this process's environment.

    Called when the credential holder is in use: the holder holds
    the token, so this process must not keep a copy around where
    it could leak into a log, a dump, or a child process.
    """
    os.environ.pop(dropbox_adapter.TOKEN_ENV, None)


def holder_call(socket_path, request):
    """One JSON request to the credential holder, one answer.

    Opens a fresh connection, sends one JSON line, reads one JSON
    line back. Raises OSError when the holder cannot be reached
    or answers something unreadable. The token never appears in
    either direction: the request carries a folder, the answer
    carries file paths.
    """
    payload = (json.dumps(request) + "\n").encode("utf-8")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(30)
        sock.connect(socket_path)
        sock.sendall(payload)
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        sock.close()
    except OSError as error:
        raise OSError(f"credential holder unreachable: {error}")
    try:
        answer = json.loads(data.decode("utf-8"))
    except ValueError:
        raise OSError("credential holder gave an unreadable answer")
    if not isinstance(answer, dict) or "ok" not in answer:
        raise OSError("credential holder gave an unreadable answer")
    return answer


def holder_ping(socket_path):
    """Check the holder answers. Raises OSError when it does not,
    so a dead socket fails here with a clear message instead of
    mid-run."""
    answer = holder_call(socket_path, {"op": "ping"})
    if not answer.get("ok"):
        raise OSError(answer.get("error", "credential holder failed"))


def holder_list_files(socket_path, folder):
    """Ask the credential holder to list a Dropbox folder.

    Returns the sorted file paths, or None when the folder does
    not exist — the same answers the adapter's own list_files
    gives. Any other failure becomes an OSError, so the runtime's
    existing failure path handles it: the decision line already
    said allowed, and the outcome line says failed.
    """
    answer = holder_call(socket_path,
                         {"op": "list", "folder": folder})
    if not answer.get("ok"):
        raise OSError(answer.get("error", "credential holder failed"))
    return answer.get("files")


def default_approver():
    """Who is approving, when nobody says: the login name."""
    try:
        return getpass.getuser()
    except Exception:
        return "reader"


def verb_phrase(record):
    """Plain words for what a log line is about, present tense."""
    verb = record.get("verb", "")
    path = record.get("path", "")
    dest = record.get("destination", "")
    who = record.get("recipient", "")
    if verb != "REQUIRE" and not path:
        # No resolved path: the statement itself is all there is.
        # A refusal of a bad line reads back as the line as written,
        # not as a verb with nothing after it.
        return record.get("statement", "").lower() or "do something"
    if verb == "SEARCH":
        return f"search {path}"
    if verb == "READ":
        return f"read {path}"
    if verb == "SHARE":
        return f"share {path} with {who}" if who else f"share {path}"
    if verb == "COPY":
        return f"copy {path} to {dest}"
    if verb == "MOVE":
        return f"move {path} to {dest}"
    if verb == "DELETE":
        return f"delete {path}"
    if verb == "RENAME":
        return f"rename {path} to {dest}"
    if verb == "SUMMARIZE":
        return f"summarize {path}"
    if verb == "EXTRACT":
        return f"extract {path}"
    if verb == "REQUIRE":
        return "the checkpoint"
    return record.get("statement", "").lower() or "do something"


def verb_phrase_past(record):
    """Plain words for what a log line is about, past tense."""
    verb = record.get("verb", "")
    path = record.get("path", "")
    dest = record.get("destination", "")
    who = record.get("recipient", "")
    if verb != "REQUIRE" and not path:
        # No resolved path: the statement itself is all there is.
        return record.get("statement", "").lower() or "did something"
    if verb == "SEARCH":
        return f"searched {path}"
    if verb == "READ":
        return f"read {path}"
    if verb == "SHARE":
        return f"shared {path} with {who}" \
            if who else f"shared {path}"
    if verb == "COPY":
        return f"copied {path} to {dest}"
    if verb == "MOVE":
        return f"moved {path} to {dest}"
    if verb == "DELETE":
        return f"deleted {path}"
    if verb == "RENAME":
        return f"renamed {path} to {dest}"
    if verb == "SUMMARIZE":
        return f"summarized {path}"
    if verb == "EXTRACT":
        return f"extracted {path}"
    return record.get("statement", "").lower() or "did something"


def read_log_line(record):
    """One plain sentence for one audit line, or None to skip it.

    A decision line says what was decided; an outcome line says
    what happened after. Both read in plain words, so a
    non-engineer can read the log without reading JSON.
    """
    if "outcome" in record:
        outcome = record["outcome"]
        if outcome == "done":
            return (f"It happened: the runtime "
                    f"{verb_phrase_past(record)}.")
        if outcome == "recorded-not-sent":
            return (f"Recorded, not sent: the runtime recorded "
                    f"{verb_phrase(record)}, and nothing was sent.")
        if outcome == "not-done-no-model":
            return (f"Not done: the runtime needs a language model "
                    f"to {verb_phrase(record)}, and this toy has "
                    f"none.")
        if outcome.startswith("failed:"):
            error = outcome[len("failed:"):].strip()
            return (f"It failed: the runtime tried to "
                    f"{verb_phrase(record)} and it failed "
                    f"({error}).")
        return None
    if "decision" in record:
        decision = record["decision"]
        who = record.get("approver", "-")
        if record.get("verb") == "REQUIRE":
            if decision == "approved-by-human":
                name = who if who not in ("-", "auto") else "a human"
                return f"{name} approved the checkpoint."
            if decision == "auto-approved":
                return ("Auto-approved for the demo, no human "
                        "involved: the checkpoint.")
            if decision == "denied":
                return "The runtime refused the checkpoint: a human said no."
            if decision == "needs-approval":
                return ("The runtime would stop and ask a human at "
                        "the checkpoint.")
            if decision.startswith("dry-run:"):
                return ("Dry run: the runtime would stop and ask a "
                        "human at the checkpoint, but nothing was "
                        "changed.")
            return None
        if decision == "allowed":
            return (f"The runtime allowed this: "
                    f"{verb_phrase(record)}.")
        if decision == "denied":
            return (f"The runtime refused this: "
                    f"{verb_phrase(record)}.")
        if decision == "approved-by-human":
            name = who if who not in ("-", "auto") else "a human"
            return f"{name} approved this: {verb_phrase(record)}."
        if decision == "auto-approved":
            return (f"Auto-approved for the demo, no human involved: "
                    f"{verb_phrase(record)}.")
        # Older logs carry "needs-model" as a decision. The runtime
        # no longer writes it — the decision is logged as allowed,
        # and the outcome says not-done-no-model — but old logs
        # still read back.
        if decision == "needs-model":
            return (f"Not done: the runtime needs a language model "
                    f"to {verb_phrase(record)}, and this toy has "
                    f"none.")
        if decision == "needs-approval":
            return (f"The runtime would stop and ask a human before "
                    f"{verb_phrase(record)}.")
        if decision.startswith("dry-run:"):
            inner = decision[len("dry-run:"):]
            if inner == "needs-approval":
                return (f"Dry run: the runtime would stop and ask a "
                        f"human before {verb_phrase(record)}.")
            return (f"Dry run: the runtime would "
                    f"{verb_phrase(record)}, but nothing was changed.")
        return None
    return None


def verify_log_records(lines):
    """Replay raw audit lines and check the hash chain.

    Returns (ok, message, broken_line): ok is True when every
    chained entry links to the one before it and its hash matches
    its fields; broken_line is the 1-based line number of the
    first entry that fails, or None. A line that is not a chained
    entry — a log from before the chain, or a line that is not
    JSON — fails at that line. Blank lines are skipped, not
    entries. The fingerprint is not re-checked: a file may
    legitimately change after the action, so a later mismatch
    proves nothing.
    """
    prev = AuditLog.GENESIS
    entries = 0
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            return False, (f"line {number} is not a readable "
                           f"audit line"), number
        if not isinstance(record, dict) or "hash" not in record \
                or "prev_hash" not in record:
            return False, (f"line {number} is not a chained "
                           f"audit entry"), number
        if record["prev_hash"] != prev:
            return False, (f"line {number} does not link to the "
                           f"previous entry"), number
        if record["hash"] != chain_hash(prev, record):
            return False, (f"line {number} does not match its "
                           f"hash"), number
        prev = record["hash"]
        entries += 1
    return True, (f"chain intact: {entries} entries, "
                  f"no broken links"), None


def verify_log_file(path):
    """Verify an audit log file's chain.

    Returns (ok, message, broken_line), the same as
    verify_log_records. Raises OSError when the file cannot be
    read.
    """
    with open(path) as f:
        lines = f.read().splitlines()
    return verify_log_records(lines)


def read_log_file(path):
    """Print an audit log in plain words, one sentence per line.

    Malformed lines are skipped with a plain note, never a crash.
    This mode changes nothing.
    """
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError as error:
        die(f"cannot read log file: {error}")
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            print(f"Skipped: line {number} is not a readable audit line.")
            continue
        if not isinstance(record, dict) or "verb" not in record \
                or ("decision" not in record
                    and "outcome" not in record):
            print(f"Skipped: line {number} is not a readable audit line.")
            continue
        sentence = read_log_line(record)
        if sentence is None:
            print(f"Skipped: line {number} is not a readable audit line.")
            continue
        print(sentence)


def main():
    parser = argparse.ArgumentParser(
        description="HNIC toy runtime: run a script of statements "
                    "against a policy, in a real folder.")
    parser.add_argument("--read-log", default=None, metavar="LOG",
                        help="read an audit log and print it in plain "
                             "words; takes only the log path")
    parser.add_argument("--verify-log", default=None, metavar="LOG",
                        help="replay an audit log's hash chain and say "
                             "where it breaks, or confirm it is intact; "
                             "takes only the log path")
    parser.add_argument("--policy", default=None,
                        help="policy file, written in HNIC")
    parser.add_argument("--script", default=None,
                        help="script file: one statement per line")
    parser.add_argument("--root", default=None,
                        help="folder the statements act on")
    parser.add_argument("--audit", default="audit.log",
                        help="audit trail file (default: audit.log)")
    parser.add_argument("--auto-approve", action="store_true",
                        help="approve every REQUIRE prompt automatically "
                             "(demo runs only)")
    parser.add_argument("--approver", default=None,
                        help="name recorded on approvals "
                             "(default: the login name)")
    parser.add_argument("--execute", action="store_true",
                        help="actually perform the allowed actions; "
                             "without it the run is dry and changes "
                             "nothing")
    parser.add_argument("--backend", default="local",
                        choices=["local", "dropbox", "mcp"],
                        help="where the files live: the local disk "
                             "(default), Dropbox (SEARCH only, "
                             "read-only), or an MCP server (SEARCH "
                             "and READ only, read-only)")
    parser.add_argument("--dropbox-root", default=None,
                        help="Dropbox folder the statements act on, "
                             "when --backend is dropbox "
                             "(e.g. /HNIC Test)")
    parser.add_argument("--credential-holder", default=None,
                        nargs="?", const="1", metavar="SOCKET",
                        help="route Dropbox calls through the "
                             "credential holder instead of holding "
                             "the token here: give the holder's "
                             "socket path, or use it bare for the "
                             "default socket (or set "
                             "HNIC_CREDENTIAL_HOLDER)")
    args = parser.parse_args()

    if args.read_log is not None:
        read_log_file(args.read_log)
        return
    if args.verify_log is not None:
        try:
            ok, message, _ = verify_log_file(args.verify_log)
        except OSError as error:
            die(f"cannot read log file: {error}")
        print(message)
        sys.exit(0 if ok else 1)
    if not args.policy or not args.script:
        parser.error("--policy and --script are required "
                     "unless --read-log is given")
    if args.backend == "dropbox":
        if not args.dropbox_root:
            parser.error("--dropbox-root is required when "
                         "--backend is dropbox")
        holder = holder_socket_path(args.credential_holder)
        if holder is not None:
            # The holder holds the token; this process never takes
            # it. Scrub it from the environment first, so even a
            # token exported in the shell cannot leak through here.
            scrub_dropbox_token()
            try:
                holder_ping(holder)
            except OSError as error:
                die(str(error))
            backend = SimpleNamespace(name="dropbox", client=None,
                                      holder=holder)
        else:
            client, error = dropbox_adapter.build_client()
            if error is not None:
                die(error)
            backend = SimpleNamespace(name="dropbox", client=client,
                                      holder=None)
        root = args.dropbox_root.rstrip("/") or "/"
    elif args.backend == "mcp":
        if holder_socket_path(args.credential_holder) is not None:
            parser.error("--credential-holder only serves Dropbox; "
                         "it has no token to hold for --backend "
                         "mcp")
        client, error = mcp_adapter.build_client()
        if error is not None:
            die(error)
        backend = SimpleNamespace(name="mcp", client=client)
        root = "/"
    else:
        if holder_socket_path(args.credential_holder) is not None:
            parser.error("--credential-holder only serves Dropbox; "
                         "it has no token to hold for --backend "
                         f"{args.backend}")
        if not args.root:
            parser.error("--root is required unless --read-log "
                         "is given")
        backend = None
        root = os.path.realpath(args.root)
        if not os.path.isdir(root):
            die(f"no such folder: {args.root}")
    try:
        rules = parse_policy(args.policy)
    except OSError as error:
        die(f"cannot read policy file: {error}")
    try:
        statements = parse_script(args.script)
    except OSError as error:
        die(f"cannot read script file: {error}")

    approver = args.approver or default_approver()

    print(f"Policy: {args.policy} ({len(rules)} rules)")
    print(f"Script: {args.script} ({len(statements)} statements)")
    if args.backend == "dropbox":
        if getattr(backend, "holder", None):
            print(f"Folder: {root} (Dropbox — SEARCH only, read-only, "
                  f"token held by the credential holder)")
        else:
            print(f"Folder: {root} (Dropbox — SEARCH only, read-only)")
    elif args.backend == "mcp":
        # The host only, never the full URL: a URL can carry
        # credentials, and the run header must not print them.
        host = urlparse(backend.client.url).hostname \
            or backend.client.url
        print(f"Server: {host} "
              f"(MCP — SEARCH and READ only, read-only)")
    else:
        print(f"Folder: {args.root}")
    if args.execute:
        print("Mode: EXECUTE — allowed actions will actually happen.")
    else:
        print("Mode: DRY RUN — nothing will change. "
              "Add --execute to actually do it.")
    print(f"Approver: {approver}")
    print()

    with AuditLog.open(args.audit) as log:
        for statement in statements:
            run_one(statement, rules, root, log, args.execute,
                    args.auto_approve, approver, backend)
            print()

    print(f"Audit trail: {args.audit}")


if __name__ == "__main__":
    main()
