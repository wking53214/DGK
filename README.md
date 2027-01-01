# DGK

DGK is a prototype governance kernel (the package calls itself the Distributed Governance Control Engine, in `pyproject.toml`). It is a single-process Python library
that checks health telemetry and text output for each transaction, decides
whether to accept it, and writes a record of what happened.

**Status: prototype. Not production software.** It is a reconstruction. The
original repository was lost, and this code was rebuilt from a conversation
export. See `PROVENANCE.md` and `RECONSTRUCTION.md`.

Contents: [Role](#role-within-tack), [What it does](#what-it-does-per-transaction), [Restart](#restart-and-recovery), [CNS connection](#optional-cns-connection), [Known gaps](#known-gaps), [What works](#what-works-and-is-tested), [Running it](#running-it), [Files and formats](#files-and-formats), [Modules](#modules), [Open items](#known-open-items).

## Role Within ≡TACK

- **What it is.** A single-process prototype kernel: per transaction it checks health telemetry and text, decides to commit or refuse, and writes a hash-chained ledger and a signed audit trail.
- **Authority matrix.** Evaluation (word-list and threshold checks), enforcement of its own accept or refuse decision inside the process, authentication of registered callers by token digest, and evidence generation (ledger plus signed audit). Verification of its own record on restart. It does not define policy beyond its built-in rules.
- **Does not own.** Distributed agreement (it is one process), production custody, or truth of the text it checks.
- **Depends on.** The standard library for the kernel; numpy is optional and the kernel never uses it; CNS is optional (see "Optional CNS connection").
- **Depended on by.** CNS: `chains/full_chain.py` runs `PerimeterGate` and `HealthGate` at ALPHA, and its `chains.yml` workflow checks out DGK's default branch with no pinned ref (CNS run 48386342936 at `911f4b0`, 2026-12-09, success). experimental: `integrations/dgk_governed.py` wraps `dgk.Kernel`; its CI tests it against DGK pinned at `da256f3` and `4a0ecd2`, and against DGK main in a job allowed to fail (run 48410285628 at `1f81db5`, 2026-12-09, success). Checked 2026-12-10.
- **Fail behavior.** Closed on refusals it implements (a refusal writes its cause; a health breach writes nothing to the ledger). A reading that is absent is refused (step 2 below). The text check is advisory and blocks nothing. The audit key sits on the same machine as the trail, so tampering is only evident against someone without the key, and a joint cut-back of ledger and audit is undetectable without an anchor, which is not configured by default.

## What it is for

The intent is a system that can prove afterward what it did and why. Two
design promises follow from that intent:

1. Current state is derived from the event record.
2. Every record is chained and signed, so editing history leaves evidence.

Only part of this is built. The gaps are listed below. Read the gaps before
you rely on the record for anything.

## What it does, per transaction

1. Checks the caller. Each caller presents a token that matches a registered
   digest and may write only to the partitions it was granted. Anything that
   is not a string is refused. This runs first, so an unauthorized request
   cannot change any state.
2. Validates the five telemetry values (`latency`, `abort_rate`, `reentry_rate`
   (the retry rate), `load_depth`, `determinism_index`). A value that is not a finite, non-negative number is
   refused. A numeric string such as `"134.2"` is accepted and converted. The
   ledger stores the string as sent while the audit trail signs the number, and
   the restart check reads the stored string the same way intake did, so the two
   match. Before that fix every start after such a commit refused with a false
   `LedgerAuditMismatch` (EXECUTED 2026-12-10 at `39e493b`; logs written then now
   start). A stored value rewritten to a different number is still refused
   (`tests/test_restart_and_record.py`). Booleans are refused too. The whole map is committed to the ledger,
   extra keys included, so anything in it that cannot be recorded (an object,
   a non-finite number, a non-string key, nesting past 8 levels, a cycle) is
   refused as well, and a refusal is written, not raised. A reading that is
   missing from the map is refused too (cause TELEMETRY_INVALID), so an empty
   map, or one whose keys are misspelled, is not read as a healthy system. Before
   this was fixed (EXECUTED 2026-11-18, at `e6874ba`), a missing reading was filled
   in with a healthy default, and an empty map, and a map holding only
   `Latency: 9999`, were both COMMITTED. Text that is not a string is refused here
   too (cause TEXT_INVALID), before the regime or the ledger changes.
3. Places the system in an operating regime. It escalates at once and
   recovers only after three calm readings in a row. Each reading is held at its
   ceiling (`TelemetryLimits`: latency 600, abort rate 1, retry rate 10, load
   5000, determinism 1) before it reaches the running statistics, so one huge
   value cannot hide later surges. The trail and the ledger keep the real value.
4. Screens the text. A request containing the word "forbidden" is refused. The
   match survives case, invisible characters, lookalike Cyrillic and Greek
   letters, and punctuation or spaces inside the word.
5. Rejects the request if a health limit is breached (latency above 500, abort
   rate above 0.25, retry rate `reentry_rate` above 2.0).
6. Checks the invariants. The only invariant can never fail (see gaps).
7. Checks the text for sycophantic phrasing and first-person identity
   language, replaces a short list of jargon words, and deletes the phrases "I
   apologize", "I think" and "As an AI". Findings are recorded.
   Nothing is blocked on this step.
8. Commits the event to the ledger file.
9. Writes one signed, chained JSON line to the audit file.

Every refusal writes a signed line with the caller, the reason, and a cause
(IDENTITY, TELEMETRY_INVALID, TEXT_INVALID, PERIMETER, HEALTH_LIMIT, or MANIFEST). The same
cause is returned to the caller as `refusal_cause`. A refused request writes
nothing to the ledger.

The caller, partition and reason text in a refusal record is cut to 256
characters (with the original length and a digest), so a caller cannot choose
how large a signed record is. Refusals from callers who failed the identity
check also share a budget (60 per 60 seconds by default). Past the budget they
are counted, not written, and one signed `refusals_suppressed` line records
the count. Refusals from authorized callers are never suppressed.

## Restart and recovery

The record is what a restart is built from.

- **Regime.** Every audit line that reaches the classifier carries its
  reading, refused ones included, because a refused health breach still moved
  the regime. A new kernel replays them in order, so the regime, the recovery
  streak and the running statistics come back exactly, except that a
  `reconciled_ledger_commit` line (below) carries no reading, so that one reading
  is not replayed. A trail written before
  this existed has no readings, and its kernel starts in NOMINAL. Ceilings apply
  to the replay too: a log that holds a reading above one, written before
  ceilings existed, recovers on restart, and its regime can then differ from the
  one it last recorded.
- **Ledger against trail.** On start, each commit the trail signed must be in
  the ledger with the same hash. A ledger that was cut back, or rewritten with
  a recomputed chain, is refused with `LedgerAuditMismatch`.
- **Crash between ledger and audit.** One ledger commit with no audit line, the
  newest of its partition, is the commit a crash interrupted. It is written to
  the trail as `reconciled_ledger_commit`. More than one, or one with later
  commits after it, is refused, because a crash cannot produce that.
- **An event this kernel did not write.** Each ledger line is signed with the
  audit key. An event that has no audit line and no valid signature is refused
  with `LedgerAuditMismatch`, so someone who can write the ledger file but lacks
  the key cannot get an event onto the trail. Lines written before signing was
  added have no signature and need none, because the trail already accounts for
  them. The exception is a crash of that older version just before the upgrade:
  its one open commit is refused too. Review it, and if it is yours, name it in
  `acknowledge_unrecorded=` as described next.
- **A gap from an older version.** Before 2026-12-31, text that was not a string
  was committed and then crashed the call before the audit line was written, and
  the next commit hid the gap from this check. A log with such a gap is now
  refused with `LedgerAuditMismatch`, which names each partition and sequence
  number. Look those commits up in the `.ledger` file. If they are yours, start
  once with `Kernel(..., acknowledge_unrecorded=[("partition", 2)])`. Each is
  written to the trail as `acknowledged_unrecorded_commit`, with
  `ledger_signature_valid` saying whether the audit key signed it, and later
  starts do not need the argument. The regime replay cannot include their readings.
- **A write that fails.** If a ledger or audit write fails partway (a full disk),
  the call raises and every later one raises `RecordIncomplete`. Fix the cause
  and start a new kernel; the checks above settle the one open commit.
- **Half-written last line.** An unfinished last line in the audit file or the
  ledger file is cut off. Only a cut in the audit file is recorded, as
  `recovered_torn_tail`; a cut in the ledger file is not recorded (EXECUTED
  2026-12-10 at `39e493b`). A whole record missing only its newline is kept.
  Damage anywhere earlier still stops the kernel. For the audit file the error
  says which record; for the ledger a broken chain names only the partition,
  and a line that is not JSON names neither.
- **Anchor (optional).** Pass `anchor=` an object with `publish` and `latest`
  (see `anchor.py`). The kernel publishes each new head and refuses to start if
  the ledger lacks a head the anchor has seen. That is the only check that
  catches the ledger and the trail being cut back together.

Call `kernel.close()` when finished. It writes any pending refusal summary and
closes the files.

## Optional CNS connection

DGK does not need CNS. It has no runtime dependency, nothing in the package imports CNS when it loads, and the kernel never imports it (`tests/test_cns_independence.py` checks this with CNS blocked). `dgk/cns_connector.py` is the one place that knows CNS exists. Install it from a clone with `pip install -e ".[cns]"`, or with `pip install "dgk[cns] @ git+https://github.com/wking53214/DGK.git"`. The bare form `pip install 'dgk[cns]'` does not work, because no package named `dgk` is published (EXECUTED 2026-11-18). The connector's error message prints the install-from-repository form. Without CNS, building a gate raises `CnsNotInstalled` and nothing else changes.

It offers two pure checks from the kernel as gates in CNS's shared gate contract (`cns.gate`), both at the `ALPHA` end because they judge a request before anything is committed:

| Gate | What it runs | PASS | not PASS |
|---|---|---|---|
| `PerimeterGate` | the perimeter rules (by default the forbidden-sequence screen) over the request text, or over every string in every field of a request mapping (`text`, `messages`, `metadata`, any other key, at any depth) | no rule rejects | `TERMINAL_BREACH` (a forbidden sequence does not become allowed by asking again) |
| `HealthGate` | the health limits over the five telemetry values | every limit holds | `RETRY` for a breached limit (load eases); `TERMINAL_BREACH`, unbound, for telemetry the kernel would refuse |

Each verdict is bound with `cns.gate.subject_digest` to what the check read: the request text (`{"text": ...}`), the whole request mapping (`{"request": ...}`), or the five readings. A verdict on one request does not bind to another. A request field the gate cannot read (bytes, an object, a non-text key, a request that contains itself) is an unbound `TERMINAL_BREACH`, and `PerimeterGate` refuses an empty rule registry with `ValueError`.

Asking a gate is not submitting a transaction. The gates do not touch the kernel, the regime tracker, the ledger or the audit trail, whereas a real transaction moves the regime on every reading it classifies. `tests/test_cns_connector.py` runs the gates and a real kernel over the same requests and checks they agree about what happens.

DGK has only the input end, so `cns_chain().complete()` is `False` by design. A repository with an `OMEGA` gate (DIT judges generated text) completes the chain.

## Known gaps

These are the gaps between the design and the code. Each one is confirmed by
reading the code.

**Record and proof**
- OPEN: cutting back the ledger and the audit trail together is not detectable
  unless an anchor is configured. The mechanism is built. Where the anchor is
  published (another host, write-once storage, a second organization) is not
  decided, and none is configured by default. An anchor on the same disk adds
  almost nothing.
- Cutting back the newest audit line alone looks the same as the interrupted
  commit above, so it is reconciled, not refused. Two or more are refused.
  The commit itself cannot be swapped for another: its signature would not match.
- The audit key sits on the same machine as the trail. Anyone who can read
  the key can forge new records, so the trail proves tampering only against
  someone who lacks the key. Use `key_path` to keep the key elsewhere.
- The ledger's own chain is unkeyed SHA-256. Its protection against a rewrite
  comes from the signed audit trail, as described above. The signature on a
  ledger line is checked only when the trail has no line for that event. It does
  not name the log it belongs to, so give each log its own key.
- A refusal summary that has not been written when the process dies is lost.
  The individual lines up to the budget are not.
- The signature on an audit line now covers every field, including one whose
  name starts with an underscore. Before this was fixed (EXECUTED 2026-11-18), one
  added to a signed line afterwards (for example `_approved_by`) was not noticed
  on restart. The standalone `sign_record` function now signs them too and
  leaves out only the `_sig` field that holds the result.

**Identity**
- The token is never stored. The registry keeps only a SHA-256 digest of it,
  so tokens must be long and random. The check is only as strong as the
  secrecy of those tokens.
- `revoke` and `rotate` take effect at once. The registry is in memory, so
  callers are registered again on every start.

**Concurrency**
- The name says "distributed." It is one process. Event appends are guarded by
  a lock, and each whole transaction runs under one lock, so concurrent calls
  cannot share a sequence number or both pass the manifest check.
- The locks are thread locks inside one process. There is no file lock, so two
  processes must not open the same `log_path`.
- The ledger and audit files are flushed but never fsynced (only
  `FileHeadAnchor` fsyncs). After a power loss the newest lines of both can be
  lost together, which looks like a clean, shorter history.

**Blocking and invariants**
- The only invariant (a critical state must have a logged escalation) can
  never fail. The kernel never creates a status change event, and the regime
  never sets the system status. The classifier can return the top regime,
  `ANOMALOUS_DRIFT` (EXECUTED 2026-12-10 at `39e493b`), but that does not reach
  the invariant.
- All partitions share one set of running statistics, and refused readings count
  in it. One extreme reading no longer hides a later surge, but an authorized
  caller who repeats them can, mostly while the kernel has seen few readings:
  five at every ceiling, then 30 normal ones, hid a surge that is otherwise
  reported as `ANOMALOUS_DRIFT`. After 300 normal readings, 20 did not. The regime
  is a signal and blocks no commit. Statistics per partition would close this.
- The text check is advisory. It records findings but blocks nothing.

**Text checks**
- The perimeter, sycophancy and identity checks are word-list heuristics. A
  synonym or a different spelling of "forbidden" still passes. The perimeter
  can also match across a word break ("for bidden"); that is accepted.
- Flattery is flagged per segment, and also when three distinct markers appear
  anywhere in the text.
- The jargon table is short and hand-written.

**Numbers**
- The entropy score adds five unlike quantities, so it is not a clean
  information measure.
- Ledger events written before 2026-11-20 were hashed with every number rounded
  to six decimal places, so their chain does not notice a stored reading changed
  past the sixth place (134.2 to 134.2000004; EXECUTED 2026-11-18). New events
  are hashed on the exact values, with a hash version inside the hash, so that
  change is now caught for them. Older events still verify the old way, so an
  existing ledger keeps loading and a mixed ledger verifies (EXECUTED
  2026-11-20 with a ledger written by the previous code). On restart the kernel
  also compares each reading the ledger stored for a commit with the exact
  reading the signed audit trail holds for it, and refuses to start on a
  difference. A reading changed in the ledger of a commit the trail never signed
  (the one commit a crash can leave without an audit line) is not compared.

**Other**
- The echo state reservoir is optional (needs numpy). The kernel never uses it.
- The version number 4.0.0 is inherited from the pasted original. It does not
  reflect a release history.

## What works and is tested

- The audit file is created owner-only and refuses a symlink at its path.
- Regime escalation and recovery, and the regime surviving a restart.
- A commit, a refusal of each cause, and a health breach that writes nothing to the ledger.
- A cut-back or rewritten ledger, a crash between ledger and audit, and a torn last line.
- Input that cannot be recorded, a write that fails partway, and a missing audit line with
  later commits after it (`tests/test_commit_and_record.py`).
- The anchor catching a joint cut-back, and a failing anchor being recorded.
- The unauthenticated flood being capped, and non-string credentials being refused.
- EXECUTED 2026-11-18 at `e6874ba`, Python 3.13, fresh environments. The command under
  "Running it" (this package and pytest, nothing else): 211 passed, 2 skipped, 1 expected
  failure (a bare ledger file cannot see its own truncation; the kernel checks it). The two
  skipped modules need CNS. With the `cns` extra and `DGK_REQUIRE_CNS=1`, as CI's second job
  runs it: 260 passed, 1 expected failure, none skipped, at CNS `v4.1.0` (the pin then) and at
  `v4.0.0`. The demo exits 0. The "260 passed" this line gave on 2026-11-15 is the with-CNS
  count, and the older "201 tests" figure was out of date. CI is set to run the tests and
  the demo on Python 3.10 to 3.13; its results were not read on 2026-11-18. Checked 2026-12-09 at
  `65a0508` (Python 3.13): 218 passed, 2 skipped, 1 expected failure without CNS; 267 passed, 1
  expected failure with the `cns` extra (CNS `v4.4.0`, the pin then) and `DGK_REQUIRE_CNS=1`
  (EXECUTED). All 8 CI jobs (test and cns, Python 3.10 to 3.13) were green at that commit (check-runs).
  Latest CI read: run 48412166579 at `39e493b` (2026-12-09), all 8 jobs green; each test job
  218 passed, 2 skipped, 1 expected failure, and each cns job 267 passed, 1 expected failure.

## Running it

Clone the repository first (no package named `dgk` is published): `git clone https://github.com/wking53214/DGK.git && cd DGK`. Python 3.10 or later; the kernel has no runtime dependency.

```bash
pip install -e .               # or: pip install -e ".[reservoir]"

python3 examples/run_kernel_demo.py   # commit, rejection, replay
python3 -m pytest tests/ -q           # 218 passed, 2 skipped, 1 expected failure (EXECUTED 2026-12-09; 267 passed with the cns extra)
```

```python
import secrets

from dgk import Kernel

# log_path (or DGK_AUDIT_LOG) is required; the file is created owner-only (0600)
kernel = Kernel(log_path="audit.log")
# token: a long random string you generate and keep secret. Only its digest is stored.
token = secrets.token_urlsafe(32)
# Register each caller once. Nothing can act until a caller is registered.
kernel.callers.register("ops-east", token, partitions=["region-us-east"])

result = kernel.process_transaction(
    partition_id="region-us-east",
    telemetry_map={
        "latency": 134.2,
        "abort_rate": 0.008,
        "reentry_rate": 0.04,
        "load_depth": 280.0,
        "determinism_index": 0.998,
    },
    text_payload="We are utilizing holistic paradigms.",
    caller_id="ops-east",
    caller_token=token,
)
# -> transaction_status COMMITTED, a block hash, a ledger sequence number,
#    and scrubbed text "We are using complete models."
kernel.close()
```

`Kernel` also takes `callers` (a `CallerRegistry`), `key_path`, `anchor` (any object with `publish` and `latest`, such as `FileHeadAnchor`) and `refusal_budget` (a `RefusalBudget`). The other building blocks the package exports (`AuditLog`, `EventStore`, `sign_record`, `verify_record`, `RuleRegistry`, `TextChecker`, `RegimeTracker` and more) are listed in `__all__` in `dgk/__init__.py`.

## Files and formats

Checked 2026-12-09 by running a commit and a refusal in a throwaway directory. One `log_path` gives three files, all created owner-only (0600):

- `<log_path>`: the audit trail, one JSON line per record, with `prev_signature`, `signature`, `signature_algorithm` (`hmac-sha256`) and `key_id`. A commit line also holds `caller_id`, `partition_id`, `stream_sequence_index`, `blockchain_hash_head`, `operational_regime`, `boundary_pass`, `boundary_faults`, `linguistic_anomalies`, `telemetry_reading` and `timestamp`. A refusal line holds `event` (`refused`), `caller_id`, `partition_id`, `timestamp`, `cause` and `reason` instead, plus `telemetry_reading` when a reading was classified.
- `<log_path>.ledger`: the hash-chained event file, one JSON line per event (`sequence_no`, `entity_id`, `actor_id`, `event_type`, `delta`, `hash`, `signature`, and others). The `delta` is the telemetry map as committed.
- `<log_path>.key`: the audit signing key, created on first use. Pass `key_path=` to keep it elsewhere.

A committed transaction returns `transaction_status` `COMMITTED`, `scrubbed_text`, `compliance_anomalies`, `stability_profile`, `ledger_sequence` and `block_hash`. A refusal returns `transaction_status` `REJECTED`, `exception_details` and `refusal_cause` (for example `TELEMETRY_INVALID` for an empty map).

Settings: `DGK_AUDIT_LOG` sets the log path when `log_path=` is not passed; one of the two is required. `DGK_REQUIRE_CNS=1` is read by the tests only, to fail instead of skip the CNS tests. The optional `cns` extra pins CNS `v5.0.0` (`pyproject.toml`). Count the tests with the summary line of `python3 -m pytest tests/ -q`, not from a stored number.

## Modules

- `taxonomy.py`: regimes, telemetry payloads, provenance, events
- `serialization.py`: canonical JSON and helpers (see gaps on rounding)
- `audit.py`: owner-only, signed and chained audit trail, with its own key file; cuts a torn last line
- `ledger.py`: hash-chained event store (append-only file, verified on load), reducer, invariants, snapshots
- `linguistics.py`: text checks and jargon normalization
- `stability.py`: running statistics, entropy, energy, regime classifier with hysteresis, optional reservoir
- `interceptors.py`: perimeter rules and the rule registry
- `identity.py`: caller tokens (digests only), partition grants, revoke and rotate
- `budget.py`: the cap on refusals from callers who failed the identity check
- `anchor.py`: the optional external anchor for ledger heads
- `kernel.py`: wires the pieces into one transaction
- `cns_connector.py`: the optional CNS gates (`PerimeterGate`, `HealthGate`)

## Known open items

OPEN: choosing where an anchor is published. The mechanism is built and tested;
without a configured anchor, cutting back the ledger and the trail together is
not detectable.
