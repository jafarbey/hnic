# HNIC Toy Runtime

The first runnable piece of HNIC (Human-Negotiated Intelligence Control).
A toy, not a product — about 2,400 lines of Python that prove the
language runs: about 1,100 in the runtime, about 170 in the adapter,
about 1,100 in the tests. The book about it is *The Exact Frame*, by J.B. Bey.

## The idea in one sentence

The agent is only the script of statements you hand to the runtime — it
never touches files directly; the runtime owns access to the folder and
carries out the allowed work itself.

## Run the demo

From this folder, one command:

```
python3 hnic.py --policy examples/policy.hnic --script examples/demo.hnic --root test-folder --auto-approve --execute
```

The demo is the ten-minute flow from Chapter 3: search one folder, share
one file with approval, a blocked copy, a blocked delete — plus one blocked
read, to show the folder-scoped DENY rule working. `--auto-approve`
answers the approval prompt for you; leave it off and the runtime stops
and asks you in the terminal.

## Dry run is the default

The book promises the examples run read-only unless the reader says
otherwise, and the toy keeps that promise: without `--execute`, the
runtime checks the policy, prints the decision and what it would do,
and logs it as `dry-run`, but it changes nothing. SEARCH and READ still
run in a dry run, because they change nothing. COPY, MOVE, DELETE,
RENAME, and SHARE are only described. Add `--execute` to actually
perform the allowed actions.

## What each file does

- `hnic.py` — the runtime. Reads a policy file and a script, checks every
  statement against the policy *before* acting, and writes the audit trail.
- `dropbox_adapter.py` — the Dropbox adapter: SEARCH only, read-only.
  Lists files under a Dropbox folder through the Dropbox SDK. The
  token comes from the `HNIC_DROPBOX_TOKEN` environment variable.
  No write calls exist in this module. It ships alongside `hnic.py`,
  which imports it at the top, so the local demo fails without it.
- `test_hnic.py` — the tests (stdlib unittest only). Run
  `python3 test_hnic.py` or `python3 -m unittest test_hnic -v`.
- `examples/policy.hnic` — the policy, in HNIC: search is allowed
  in `/clients`, sharing needs approval and is allowed in
  `/clients`, delete and copy are denied, reading `/finance` is
  denied.
- `examples/demo.hnic` — the demo script: one statement per line.
- `test-folder/` — the folder the statements act on: a client file, a
  contract, a finance folder with a salary sheet, a tax return.
- `audit.log` — created when you run it. One JSON object per line.
  The first line for a statement is the decision, written *before*
  the action runs, so a crash still leaves the record of what was
  decided. After an allowed or approved statement is handled, a
  second line records the outcome: `done`, `recorded-not-sent` for
  a SHARE (no adapter that sends yet, so nothing leaves the machine), `failed:
  <error>` when the action raised, or `not-done-no-model` for
  SUMMARIZE and EXTRACT (the decision was allowed, but the model is
  not here, so nothing was done). Denied, dry-run, and
  needs-approval decisions get no outcome line — nothing was
  attempted. The one exception is a statement that needs a model:
  nothing was done, and the outcome line says so. Each line
  names the verb, the resolved path actually touched (and the
  destination for COPY, MOVE, and RENAME), the recipient for
  SHARE, the decision, and who approved it (`-` when nobody did,
  `auto` when `--auto-approve` answered). A READ and a SHARE do not
  look the same in the log: the SHARE line carries `"verb":
  "SHARE"` and `"recipient": "Mara Voss"`, while a READ line
  carries `"verb": "READ"` and no recipient field. Example lines:
  `{"timestamp": "2026-12-01T02:02:15", "statement": "SHARE
  /clients/contract-bartow.txt WITH Mara Voss", "verb": "SHARE",
  "decision": "auto-approved", "approver": "auto", "path":
  "/clients/contract-bartow.txt", "recipient": "Mara Voss"}` and
  `{"timestamp": "2026-12-01T02:02:15", "statement": "SHARE
  /clients/contract-bartow.txt WITH Mara Voss", "verb": "SHARE",
  "outcome": "recorded-not-sent", "path":
  "/clients/contract-bartow.txt", "recipient": "Mara Voss"}`.
  Read it back in plain words with `python3 hnic.py --read-log
  audit.log` — one plain sentence per line, so a non-engineer can
  read what happened without reading JSON.
- `DEMO-TRANSCRIPT.md` — the recorded output of a real demo run.

## How the decision works

For every statement, in this order:

1. A matching DENY rule refuses it.
2. Every folder the statement touches must match an ALLOW rule.
   Silence is not permission — a statement with no ALLOW rule is
   refused here, before anyone is asked, so a human is never
   asked to approve what the policy would refuse anyway.
3. A matching REQUIRE rule stops and asks a human.
4. Approved, or allowed outright, when every pair passed.

An approval satisfies the REQUIRE rule, not the ALLOW rule — but
the ALLOW check already ran, so nobody is asked to approve what
the policy refuses anyway.

COPY and MOVE are checked twice: the folder the file comes from and the
folder it goes to. RENAME is checked for both folders too. Every path is
resolved once, with realpath, against the real root folder, and that same
resolved path is used for the policy check and the action — so a `..` or
a symlink cannot slip a file past the rules. A path that escapes the
root folder is denied, never acted on. Policy matching ignores case, so
a rule written for `/finance` also catches `/FINANCE`. Paths may be
quoted when they contain spaces: `READ "/clients/my file.txt"`.

COPY, MOVE, and RENAME refuse when the destination already exists.
Overwriting is a backdoor delete, and this toy never overwrites — not
even renaming a file to its own name.

## Read the log back in plain words

`python3 hnic.py --read-log audit.log` reads a JSON-lines audit log
and prints one plain sentence per line: a decision line says what
was decided, an outcome line says what happened after. A SHARE
decision line becomes a sentence naming the file, the recipient,
and who approved it; its outcome line becomes a sentence saying
it was recorded and nothing was sent. A malformed line is skipped
with a plain note, never a crash. The mode takes only the log path
and changes nothing.

Approvals are recorded with a name on them: `--approver NAME` names the
approver (the login name when not given). `--auto-approve` records
`auto-approved`, never `approved-by-human`, and `auto` in the approver
field, because no human approved anything. The audit line records the
resolved path actually touched, not the path as written — and because
each line is one JSON object, a path holding ` | ` or quotes is just
string content: it cannot forge a new column. A file named
`x | auto-approved | auto.txt` logs as one object whose `path` field
holds the whole name, and nothing else changes.

A malformed policy line fails closed with a clear one-line error, not a
traceback: the policy is the safety core, so a half-read policy must
not run.

## Dropbox adapter (SEARCH only)

The first real adapter: SEARCH runs against a Dropbox folder instead
of a folder on the local disk. The policy check is unchanged and
still runs first — a denied SEARCH never reaches Dropbox, and the
tests prove it. Everything else stays local: on the Dropbox backend,
any verb other than SEARCH (and the bare REQUIRE checkpoint) is
refused with "not adapted to Dropbox yet — SEARCH only", and the
refusal is logged like any other decision.

Setup, two steps:

```bash
pip install dropbox
read -rs HNIC_DROPBOX_TOKEN && export HNIC_DROPBOX_TOKEN
```

Type the token at the prompt after the read command: it is not echoed,
and it never lands in shell history.

Make the token in the Dropbox App Console: create an app called
HNIC Toy Test with scoped access and App folder access, generate an
access token right before you run the toy, and keep it in the
environment — never in a file, never in the repo, never printed.
App folder access means the token can only see inside the app's own
folder, which is the point: the toy gets the test files and nothing
else.
Two things to know about the token: it only needs the
`files.metadata.read` scope, because the adapter only lists files;
and a generated token lasts about four hours, so generate it right
before you run the toy. When the token expires, the next SEARCH
fails and the outcome line says so — a failed outcome, not a
traceback. Anything longer-lived needs the OAuth code flow with a
refresh token, which the toy does not do yet.
The test files live in the app's folder, `/Apps/HNIC Toy Test/`,
which mirrors the
local `test-folder/` (the same client files, contract, salary sheet,
and tax return).

Run the demo against it:

```bash
python3 hnic.py --policy examples/policy.hnic --script examples/demo.hnic --backend dropbox --dropbox-root "/" --auto-approve --execute
```

SEARCH lists the real files in `/clients`. The demo's SHARE, READ, COPY,
and DELETE are refused on this backend, because only SEARCH is
adapted — the log shows the refusal, and nothing is attempted.

What this proves, and what it does not: it proves the translation —
the same policy, the same decision, against real files in a real
folder. It does not prove the token claim, because the toy runs in
one process. The runtime as a separate process holding the token,
with the agent talking to it over a socket, is the piece that makes
"the agent never sees the token" true. That split is still to come.

## Honest limits

- SUMMARIZE and EXTRACT are stubs. They print that they need a language
  model behind them and do not pretend to work.
- SHARE is recorded, not sent — the Dropbox adapter serves SEARCH
  only, read-only; there is no Drive adapter yet.
- Approval is a terminal prompt, not a signed approval flow.
- The policy language is small on purpose: ALLOW, DENY, and REQUIRE
  approval, with an optional IN folder. That is the whole toy.

## Optional extensions

Two designs are written up here, not built, so a builder can pick them
up. They are optional. The book does not promise them.

**A fingerprint of the file at decision time.** At the moment of the
decision, the runtime takes a fingerprint of the file — a hash of its
contents, for example SHA-256 — and writes it down next to the path in
the decision line. A week later anyone can take the file's fingerprint
again and compare. If the fingerprints match, the file is the one that
went out. If they do not, the file changed, and the record says so by
saying nothing more than that the fingerprint is different. The
platforms already supply the fingerprint: Dropbox records a content
hash for every file, and Drive records a checksum, so an adapter could
ask the platform for it at decision time instead of reading the file.
A hash of the policy, written down next to the fingerprint, would say
which rules the decision ran under.
Caveats, stated plainly: a fingerprint says only that a file is
different, not what changed, and it cannot bring the old version back —
for that you would need to keep copies. Fingerprinting a huge file at
every decision takes time. And a fingerprint of a short or guessable
file can leak what the file is: for most files that is fine, and for a
file whose contents are short enough to guess, the fingerprint is a
clue, not a secret.

**A hash-chained audit log.** Each line of the record carries the hash
of the line before it, so every line is tied to the one that came
before. Change one old line, and the line after it stops matching, and
every line after that one stops matching too, all the way to the end.
The tampering becomes visible the moment anyone checks the chain,
because the break is in the record itself. Caveats: the chain makes
cheating detectable, not impossible. Someone can still change the
record — they just cannot hide it, unless they rewrite every line after
the change as well, re-chaining the whole log from the point they
touched. To prevent even that, the latest fingerprint would have to
live somewhere the person changing the log cannot reach, which is more
machinery than a toy.

Both designs stay out of the grammar. They belong to the audit record
only, and the book mentions them only in the audit chapter.
