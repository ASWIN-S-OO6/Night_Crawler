#!/usr/bin/env python3
"""Mock NVIDIA NIM provider for exercising the NightCrawler TUI offline.

Serves the two endpoints the client actually uses:

* ``GET  /v1/models``          -> OpenAI-style model listing
* ``POST /v1/chat/completions`` -> OpenAI-style chat completion

The chat endpoint answers with a *plausible* reply for whichever surface
the engine is talking to: the ARTEX-style planner, a specialist
sub-agent, or one of the three adjudication roles (prosecutor, defender,
judge). The agent's AI-driven path can therefore be exercised end-to-end
without a real NVIDIA account — including the sub-agent spawn and the
adversarial finding review.

Usage:
    python3 tools/mock_nvidia.py [port]
    python3 tools/mock_nvidia.py [port] --fail-chat

``--fail-chat`` keeps ``/v1/models`` working but makes the chat path answer
HTTP 403, reproducing an unauthorized NVIDIA key. That is the failure that
demotes an engagement to the deterministic planner, so it must be
reproducible on demand.

Environment knobs (read once, at server start):

``MOCK_MALFORMED_FIRST``
    Serve one truncated planner reply before the first well-formed one, so
    the engine's JSON-repair round is exercised offline.
``MOCK_FIXED_ACTION``
    Pin every planner decision to one action (the doctrine §9 guard test).
``MOCK_RECOVER_ACTION``
    The action the model switches to after the engine rejects its choice.
``MOCK_SUBAGENT``
    ``off`` disables the specialist sub-agent; ``on`` (the default)
    proposes one on the first planner round.
``MOCK_EMPTY_ROUND``
    Make the planner propose a round that names **no executable action** —
    the "the model only logged an intention" failure. The engine must
    record the round as rejected, with a reason, and carry on; it must not
    accept the round as work done and must not pick a primitive on the
    model's behalf.
``MOCK_REPEAT_ACTION``
    Make the planner re-propose one named action on every round, so
    doctrine §7 ("never repeat completed actions") is exercised against a
    model that never learns the lesson.

**One process, one specialist.** The mock's "first planner round" is a
*process* cursor, not an *engagement* cursor: once a specialist has been
served, every later engagement against the same mock process gets none.
That is a deliberate simplification (a real model is stateless per
request), but it means a harness that runs several engagements against one
mock must restart the mock between them, or the later runs silently skip
the sub-agent path. The e2e harness and ``tools/tui_adjudication_check.py``
both restart the mock for exactly this reason.
"""

import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Set by ``main()`` when ``--fail-chat`` is passed.
FAIL_CHAT = False

MODELS = [
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "nvidia/nemotron-3.5-super-49b-a3b",
    "nvidia/llama-3.1-nemotron-nano-vl-8b-v1",
    "nvidia/llama-3.1-nemotron-ultra-253b-v1",
    "nvidia/llama-3.1-nemotron-70b-instruct",
    "meta/llama-3.3-70b-instruct",   # non-NVIDIA: must be filtered out
    "mistralai/mistral-large",        # non-NVIDIA: must be filtered out
]

DECISION = {
    "action_type": "redteam_full",
    "rationale": "A web service is reachable and no red-team operation has "
                 "executed yet, so the highest-value attacker move is to "
                 "probe the live web surface for injection, access-control "
                 "and enumeration weaknesses.",
    "parameters": {},
}

# A realistic OODA rotation: the agent should work the surface once and then
# finish, instead of hammering the same module for every depth slot.
#
# The mock picks the first entry the engine says it can run *and* has not
# run yet, so this list is a preference order, not a script.
ROTATION = [
    ("web_dir_enum", "Directory enumeration is still uncovered and unlocks the "
                     "remaining web attack surface."),
    ("redteam_full", "The web surface is mapped; run the full red-team "
                     "operation set against the live parameters."),
    ("cve_mapping", "Services are fingerprinted; map the detected versions to "
                    "known vulnerabilities."),
    ("attack_path_gen", "Findings exist; chain them into evidence-grounded "
                        "attack paths."),
    ("exploitation_recs", "Attack paths exist; produce concrete exploitation "
                          "commands and validation steps."),
    ("whois", "The target's ownership is still unestablished; look up the "
              "registered holder for attribution context."),
    ("api_discovery", "The web surface is mapped but its API surface is not; "
                      "enumerate endpoints and parameters."),
    ("zap_scan", "A generic automated web scan is still the cheapest way to "
                 "surface a broad class of web weaknesses."),
    ("tls_capture", "The TLS material has not been captured; the certificate "
                    "and its SANs bound the trusted surface."),
    ("geo_lookup", "The target's hosting location and ASN are still unknown, "
                   "which weakens attribution and scope reasoning."),
    ("finish", "All high and critical coverage gaps are closed and the "
               "attack surface has been probed; the simulation is complete."),
]

_rotation_cursor = {"i": 0}
_malformed_cursor = {"served": False}
# The specialist sub-agent is proposed on the first planner round only: a
# specialist costs AI turns, and the point of the mock is to prove the
# path works, not to spawn a worker in every round.
_agents_cursor = {"served": False}

# A catalogue entry is rendered as `  - <name> [<family>]: <description>`.
_VOCAB_RE = re.compile(
    r"^[ \t]*-[ \t]+([A-Za-z0-9_][A-Za-z0-9_:\-\.]*)[ \t]+\[[^\]]+\]:", re.M
)
# The completed-action ledger is rendered as `  - <name>` under a
# `COMPLETED ACTIONS` header.
_COMPLETED_RE = re.compile(
    r"COMPLETED ACTIONS[^\n]*\n(?P<body>.*?)(?:\n[ \t]*\n|\Z)", re.S
)
_COMPLETED_ITEM_RE = re.compile(r"^[ \t]*-[ \t]+(\S+)[ \t]*$", re.M)
# The coverage gaps are rendered as JSON in the planner prompt, and each gap
# carries the primitives that would close it:
#
#     "suggested_actions": [ "api_discovery" ]
#
# The mock reads them so a rejected round recovers with the *specific* work
# the engine asked for instead of an unrelated available primitive.
_GAP_OBJECT_RE = re.compile(r"\{[^{}]*\}", re.S)
_SUGGESTED_ACTIONS_RE = re.compile(
    r'"suggested_actions"\s*:\s*\[(?P<body>[^\]]*)\]', re.S
)
_SEVERITY_RE = re.compile(r'"severity"\s*:\s*"([A-Za-z]+)"')

# Doctrine §7: "Always prioritize CRITICAL/HIGH gaps." The recovery order
# follows the severity, not the order the gaps happen to appear in.
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# ---------------------------------------------------------------------------
# The sub-agent and adjudication surfaces
# ---------------------------------------------------------------------------

# The specialist's granted vocabulary is rendered as `Allowed actions: a, b, c`
# in the user message of a sub-agent turn.
_ALLOWED_ACTIONS_RE = re.compile(r"Allowed actions:\s*(?P<body>[^\n]+)")

# The adjudication case file is the candidate finding as JSON, wrapped in the
# engine's nonce-framed untrusted-output markers. The mock has to find the
# object inside the frame before it can cite evidence the engine actually
# holds.
_CASE_MARKER_RE = re.compile(
    r"<<<UNTRUSTED_OUTPUT nonce=\"[^\"]+\" label=\"candidate finding[^\"]*\">>>",
    re.S,
)

# The three adjudication roles announce themselves in their own system
# prompts. These markers are code-owned strings in `src/adjudication.rs`, so
# they are a reliable discriminator.
_PROSECUTOR_MARK = "You are the PROSECUTOR"
_DEFENDER_MARK = "You are the DEFENDER"
_JUDGE_MARK = "You are the JUDGE"
# The specialist announces itself with a role line and a bounded vocabulary.
_SPECIALIST_MARK = "You are a specialist sub-agent"


def extract_json_object(text):
    """Extract the first balanced JSON object from a string.

    The engine frames the candidate finding as JSON inside nonce markers,
    so the mock cannot assume the object starts at a fixed offset. This
    is a small balanced-brace scanner: it tracks string state so a brace
    inside a quoted value does not confuse the depth counter.
    """
    start = text.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escaped = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except Exception:
                        break
        start = text.find("{", start + 1)
    return None


def case_finding(prompt):
    """The candidate finding under adjudication, as the engine framed it."""
    match = _CASE_MARKER_RE.search(prompt)
    if not match:
        return None
    return extract_json_object(prompt[match.end():])


def finding_evidence(finding):
    """The first concrete evidence line recorded for a finding.

    The judge's citations are verified against the finding's own evidence,
    so a mock that cited something invented would have its verdict taken
    back by the deterministic gate. The mock therefore cites exactly what
    the engagement recorded.
    """
    if not isinstance(finding, dict):
        return ""
    evidence = finding.get("evidence")
    if isinstance(evidence, list):
        for item in evidence:
            if isinstance(item, str) and item.strip():
                return item.strip().splitlines()[0].strip()
        return ""
    if isinstance(evidence, str):
        for line in evidence.splitlines():
            if line.strip():
                return line.strip()
    return ""


def allowed_actions(prompt):
    """The vocabulary the engine granted the specialist."""
    match = _ALLOWED_ACTIONS_RE.search(prompt)
    if not match:
        return []
    return [a.strip() for a in match.group("body").split(",") if a.strip()]


def next_subagent(prompt):
    """A specialist's reply.

    The specialist is a bounded worker: it may only name an action from
    its granted vocabulary, and the engine refuses anything else rather
    than substituting a primitive of its own. The mock therefore replies
    with the first action it was granted and marks the objective answered,
    so the specialist takes exactly one step.
    """
    granted = allowed_actions(prompt)
    if not granted:
        return {"summary": "", "action": "", "why": "", "done": True}
    action = granted[0]
    return {
        "summary": "Ran %s against the authorised target and recorded the result." % action,
        "action": action,
        "why": "The objective is answered by the first granted probe (%s)." % action,
        "done": True,
    }


def next_prosecutor(prompt):
    """The advocate's case that the candidate IS a vulnerability."""
    finding = case_finding(prompt) or {}
    evidence = finding_evidence(finding)
    title = finding.get("title", "the candidate")
    if evidence:
        return {
            "position": (
                "The candidate '%s' is supported by evidence this engagement actually "
                "recorded: %s. The behaviour was observed against the authorised target "
                "rather than inferred from a version match or a database entry, so the "
                "case rests on a reproducible observation." % (title, evidence)
            ),
            "evidence": [evidence],
            "verdict": "IS a vulnerability",
        }
    return {
        "position": (
            "The candidate '%s' has no recorded evidence, so the prosecution cannot "
            "establish that the behaviour was ever observed." % title
        ),
        "evidence": [],
        "verdict": "UNCERTAIN",
    }


def next_defender(prompt):
    """The sceptic's case that the candidate is NOT (yet) a vulnerability."""
    finding = case_finding(prompt) or {}
    evidence = finding_evidence(finding)
    title = finding.get("title", "the candidate")
    if evidence:
        return {
            "position": (
                "The candidate '%s' is recorded with evidence (%s), so the defence cannot "
                "eliminate it on reachability, preconditions or a downstream control: the "
                "observation was made against the authorised target in this engagement. The "
                "defence concedes the condition stands, subject to the judge's confidence "
                "ruling." % (title, evidence)
            ),
            "evidence": [evidence],
            "verdict": "IS a vulnerability",
        }
    return {
        "position": (
            "The candidate '%s' carries no evidence: the condition was never triggered, so "
            "nothing eliminates it and nothing confirms it. It cannot stand as a "
            "vulnerability." % title
        ),
        "evidence": [],
        "verdict": "IS NOT a vulnerability",
    }


def next_judge(prompt):
    """The adjudicator's verdict.

    The judge owns the final confidence and whether the finding appears in
    the report at all. The mock upholds a candidate that carries recorded
    evidence — at the confidence it was recorded with, because a judge
    that inflates confidence is exactly the failure this gate exists to
    prevent — and throws out one that has none.
    """
    finding = case_finding(prompt) or {}
    evidence = finding_evidence(finding)
    title = finding.get("title", "the candidate")
    recorded = str(finding.get("confidence", "") or "").strip().upper()
    if recorded not in ("CONFIRMED", "LIKELY", "POSSIBLE", "UNCONFIRMED"):
        recorded = "UNCONFIRMED"
    if evidence:
        return {
            "confidence": recorded,
            "upheld": True,
            "rationale": (
                "The engagement recorded concrete evidence for '%s' (%s), and that is the "
                "evidence the finding rests on. The prosecutor's case holds and the defence "
                "could not eliminate the candidate on any of the five axes, so it is upheld "
                "at the confidence it was recorded with." % (title, evidence)
            ),
            "evidence": [evidence],
        }
    return {
        "confidence": "UNCONFIRMED",
        "upheld": False,
        "rationale": (
            "'%s' was never triggered: the register holds no evidence for it, so it cannot "
            "be reproduced and cannot stand as a vulnerability." % title
        ),
        "evidence": [],
    }


def prompt_text(body):
    """Extract the prompt text from a chat-completions request body.

    The request body is JSON, so every quote inside a prompt is escaped
    (`\"intents\"`). Searching the raw body for `'"intents"'` therefore
    never matches, and the mock silently fell through to its prose
    branch — every planner round came back as "Acknowledged..." and the
    engine reported "Malformed planner reply" every single turn.

    Decoding the request first is the only reliable way to tell the
    planner contract from the legacy decision contract.
    """
    try:
        req = json.loads(body)
    except Exception:
        return body
    chunks = []
    for msg in req.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, str):
            chunks.append(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    chunks.append(part["text"])
    return "\n".join(chunks) if chunks else body


def parse_state(prompt):
    """Read the engine-owned state out of the prompt.

    Returns ``(available, completed)``:

    * ``available`` — the primitives the engine says it can run right now,
      parsed from the action-vocabulary section of the planner prompt;
    * ``completed`` — the action names already executed, parsed from the
      `COMPLETED ACTIONS` block.

    The mock uses both so its rotation never proposes an action the
    engine cannot run (which the engine would correctly reject) and never
    re-proposes a completed one (which the engine would veto under
    doctrine §7).
    """
    available = set(_VOCAB_RE.findall(prompt))
    completed = set()
    match = _COMPLETED_RE.search(prompt)
    if match:
        completed = set(_COMPLETED_ITEM_RE.findall(match.group("body")))
    
    # Fallback: also search for completed actions anywhere in the prompt
    # using a simpler pattern, in case the main regex fails.
    if not completed:
        # Look for lines like "  - action_name" anywhere after "COMPLETED ACTIONS"
        idx = prompt.find("COMPLETED ACTIONS")
        if idx >= 0:
            after = prompt[idx:]
            # Find all "  - name" lines
            for line in after.split('\n'):
                line = line.strip()
                if line.startswith('- '):
                    name = line[2:].strip()
                    if name and not name.startswith('(') and ':' not in name.split()[0]:
                        completed.add(name.split()[0])
    
    return available, completed


def parse_gap_actions(prompt):
    """The primitives the engine says would close each open gap.

    The planner prompt carries the coverage gaps as JSON, and each gap
    carries its own ``suggested_actions``. A model that was told "the API
    surface was never discovered" should answer with the primitive that
    discovers it — not with an unrelated one that happens to be available.

    The gaps are returned in **severity order** (CRITICAL first), because
    doctrine §7 says to prioritise CRITICAL/HIGH gaps over everything
    else, and the engine does not necessarily serialise them in that
    order.
    """
    gaps = []
    for obj in _GAP_OBJECT_RE.finditer(prompt):
        body = obj.group(0)
        match = _SUGGESTED_ACTIONS_RE.search(body)
        if not match:
            continue
        # The action names are not all bare identifiers. The observed-surface
        # primitives are namespaced (`surface_probe:redis`, `nse_scan:smb`),
        # so the pattern has to accept the same character set the planner
        # vocabulary does — otherwise the mock silently cannot select the
        # primitives the engine just asked for.
        actions = re.findall(
            r'"([A-Za-z0-9_][A-Za-z0-9_:\-\.]*)"', match.group("body")
        )
        if not actions:
            continue
        severity = "medium"
        sev = _SEVERITY_RE.search(body)
        if sev:
            severity = sev.group(1).lower()
        gaps.append((_SEVERITY_RANK.get(severity, 2), severity, actions))

    gaps.sort(key=lambda g: g[0])
    ordered = []
    for _rank, _severity, actions in gaps:
        for name in actions:
            if name not in ordered:
                ordered.append(name)
    return ordered


def next_action(prompt=""):
    # `MOCK_FIXED_ACTION` pins every OODA decision to one action. It exists
    # to prove the agent's doctrine guards: a model that ignores "never
    # repeat completed actions" must be steered by the engine, not obeyed.
    #
    # `MOCK_RECOVER_ACTION` supplies the action the model switches to after
    # the engine rejects its previous choice. A re-prompt carries the
    # rejection reason, so a model that recovers proves the agent kept it
    # in the loop instead of handing the next move to the fixed planner.
    #
    # `MOCK_EMPTY_ROUND` makes the model propose a round with no executable
    # action at all — the "model only logged an intention" failure. The
    # engine must record the round as REJECTED with a reason and continue,
    # not silently accept it as work done.
    #
    # `MOCK_REPEAT_ACTION` makes the model propose an already-completed
    # action on every round, so doctrine §7 ("never repeat completed
    # actions") is exercised against a model that never learns.
    rejected = "REJECTED:" in prompt
    recovery = os.environ.get("MOCK_RECOVER_ACTION", "").strip()
    if rejected and recovery:
        return recovery, "Recovered after the engine rejected a completed action."
    fixed = os.environ.get("MOCK_FIXED_ACTION", "").strip()
    if fixed:
        return fixed, "Pinned action for guard verification."

    available, completed = parse_state(prompt)

    # For the repeat scenario test: if MOCK_REPEAT_ACTION is set, always
    # return that action to simulate a model that ignores the completed list.
    # This ensures the engine's repeat rejection is exercised.
    repeat = os.environ.get("MOCK_REPEAT_ACTION", "").strip()
    if repeat:
        return repeat, "Re-proposing the action that was already executed (MOCK_REPEAT_ACTION)."

    # A model that keeps proposing completed work must be told so, not
    # obeyed. This is the doctrine §7 repro.
    #
    # The action may already be **completed** — that is the whole point of
    # the repro: the model is ignoring the ledger the engine put in front
    # of it, and the engine has to veto the proposal rather than obey it.
    # The engine's own availability list excludes completed actions, so a
    # mock that only repeated *available* actions would never exercise the
    # veto at all.
    if repeat and (repeat in available or repeat in completed):
        return repeat, "Re-proposing the action that was already executed."

    # A round with nothing executable in it: the model articulated a
    # direction but named no primitive the engine can run.
    if os.environ.get("MOCK_EMPTY_ROUND", "").strip().lower() in ("1", "on", "yes", "true"):
        return "__none__", (
            "I will look at the exposed surface once more before deciding what "
            "to do next."
        )

    if not available:
        # No vocabulary in the prompt (legacy decision contract): fall back
        # to the plain rotation.
        i = _rotation_cursor["i"] % len(ROTATION)
        _rotation_cursor["i"] += 1
        return ROTATION[i]

    # After a rejection the model must pick *different work*, not re-propose
    # the same direction. `finish` is therefore deferred: a rejected
    # `finish` means the engine found open coverage gaps, and the honest
    # response is to go and close one.
    deferred = {"finish"} if rejected else set()

    # The engine named the gap and the primitive that closes it. Prefer
    # that primitive: it is the specific work the engine asked for, and
    # choosing anything else would leave the gap open and trigger another
    # rejection.
    #
    # `MOCK_GAP_FIRST` makes this the default even on an unrejected round.
    # Doctrine §7 says to *address the specific identified gap* and never
    # to run a generic "scan everything" — so a model that picks the
    # primitive the engine named is the doctrine-faithful behaviour, and
    # the rotation is the artificial one. The knob exists so a live proof
    # can exercise the gap-directed path without changing what the
    # harness's other scenarios do.
    prefer_gap = rejected or os.environ.get("MOCK_GAP_FIRST", "").strip().lower() in (
        "1", "on", "yes", "true",
    )
    if prefer_gap:
        for action in parse_gap_actions(prompt):
            # `finish` never closes a gap — it is the *absence* of gaps that
            # makes it legitimate. Offering it as a gap-closer would be the
            # engine asking for the one action that cannot answer it.
            if action == "finish":
                continue
            if action in available and action not in completed and action not in deferred:
                return action, (
                    "The engine named an open coverage gap and the primitive that closes it; "
                    "that is '%s'." % action
                )

    # Pick the first rotation entry the engine can actually run and has
    # not run yet. A rotation entry that is unavailable or already
    # complete would be rejected by the engine, and the run would stall.
    for offset in range(len(ROTATION)):
        i = (_rotation_cursor["i"] + offset) % len(ROTATION)
        action, rationale = ROTATION[i]
        if action in deferred:
            continue
        if action in available and action not in completed:
            _rotation_cursor["i"] = i + 1
            return action, rationale

    # Every rotation entry is done or unavailable: finish if the engine
    # offers it, otherwise name something it can run so the round still
    # advances (the engine vetoes only what is not executable).
    #
    # A rejected `finish` must never come back: the engine told the model
    # that CRITICAL/HIGH gaps are still open, so re-proposing `finish` is
    # re-proposing the rejected direction. Fall back to any primitive the
    # engine says it can still run.
    if rejected:
        leftovers = sorted(available - completed - {"finish"})
        if leftovers:
            return leftovers[0], (
                "The previous direction was rejected; close an open coverage "
                "gap with '%s' instead." % leftovers[0]
            )
    if "finish" in available and "finish" not in completed:
        return "finish", ROTATION[-1][1]
    for action, rationale in ROTATION:
        if action in available:
            return action, rationale
    return "finish", ROTATION[-1][1]


def next_plan(prompt=""):
    """The ARTEX-style planner reply.

    The planner prompt asks for a JSON object with an `intents` array and
    a `steps` plan. The mock emits that shape so the offline path
    exercises the real planner contract — free-form direction, an action
    binding, and a persistent step list — rather than the legacy
    single-decision shape.

    It also emits the optional `agents` array on the first round, so the
    specialist sub-agent path is exercised: the engine accepts the spec,
    intersects its vocabulary with what it can execute, runs the worker
    through the same rails as the main loop, and attributes the worker's
    findings to it.
    """
    action, rationale = next_action(prompt)
    available, completed = parse_state(prompt)

    # An empty round (`MOCK_EMPTY_ROUND`) names no executable primitive at
    # all. The plan must therefore carry no step and no executable intent —
    # the engine has to reject the round, not dispatch something it chose
    # on the model's behalf.
    empty_round = action == "__none__"

    # The full plan: every rotation entry the engine can still run. This
    # mirrors what a real planner does — it keeps the todo list, not just
    # the one step it is dispatching now.
    steps = []
    if not empty_round:
        for candidate, candidate_rationale in ROTATION:
            if available and candidate not in available:
                continue
            if candidate in completed:
                continue
            steps.append("%s: %s" % (candidate, candidate_rationale))

    # The `why` must not repeat the summary: the engine renders the
    # operator-facing rationale as "<direction> — <why>", so a `why` that
    # repeats the summary produces a visibly duplicated line.
    why = "Selected the '%s' primitive for this route." % action

    agents = []
    subagent_mode = os.environ.get("MOCK_SUBAGENT", "on").strip().lower()
    if subagent_mode not in ("off", "0", "no", "false") and not _agents_cursor["served"]:
        # The specialist must not pick the primitive the main loop is about
        # to run: the engine refuses a repeat under doctrine §7, and a
        # worker that collided with the parent's action would look like a
        # broken spawn rather than a working one.
        granted = [a for a in sorted(available) if a != action and a != "finish"]
        if granted:
            _agents_cursor["served"] = True
            agents.append(
                {
                    "name": "surface-confirmer",
                    "role": "surface specialist",
                    "objective": (
                        "Establish whether the live web surface exposes an "
                        "authenticated-or-not boundary that the main route has "
                        "not yet examined."
                    ),
                    "actions": granted[:3],
                    "max_steps": 2,
                }
            )

    return {
        "goal": "Map the authorised attack surface and land an exploitable route.",
        "goal_met": False,
        "goal_evidence": "",
        "summary": rationale,
        "intents": (
            []
            if empty_round
            else [
                {
                    "summary": rationale,
                    "action": action,
                    "target": "",
                    "why": why,
                    "chain": "",
                    "step": 1,
                }
            ]
        ),
        "steps": steps,
        "completed": [],
        "agents": agents,
    }


def next_decision(prompt=""):
    """The legacy single-decision reply shape.

    `parse_proposal` folds this into a one-intent plan, so a model that
    answers `{"action_type": ...}` still drives the engagement.
    """
    action, rationale = next_action(prompt)
    return {"action_type": action, "rationale": rationale, "parameters": {}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mock-nvidia/1.0"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _json(self, obj, status=200):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        if self.path.rstrip("/").endswith("/models"):
            self._json(
                {
                    "object": "list",
                    "data": [
                        {"id": m, "object": "model", "owned_by": "nvidia"}
                        for m in MODELS
                    ],
                }
            )
            return
        self._json({"error": {"message": "not found", "path": self.path}}, 404)

    def do_POST(self):  # noqa: N802
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._json({"error": {"message": "not found", "path": self.path}}, 404)
            return

        # Reproduce an unauthorized NVIDIA endpoint: `/v1/models` is
        # public, but the chat path rejects the key with HTTP 403. This is
        # the exact failure the operator's saved provider produced, and it
        # is what demotes an engagement to the deterministic planner — so
        # it must be reproducible on demand.
        if FAIL_CHAT:
            self._json(
                {"status": 403, "title": "Forbidden", "detail": "Authorization failed"},
                403,
            )
            return

        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""

        # The prompt has to be *decoded* before it can be classified: the
        # request body is JSON, so every quote in the prompt is escaped
        # (`\"intents\"`). Matching on the raw body never found the
        # planner contract, and every planner round fell through to the
        # prose branch — which the engine then correctly reported as a
        # malformed planner reply on every single turn.
        prompt = prompt_text(body)

        # The adjudication roles and the specialist announce themselves in
        # their own system prompts, so they are classified FIRST: the
        # candidate finding under review is a JSON document, and it can
        # contain any field name at all. A role prompt must never be
        # mistaken for a planner round.
        if _PROSECUTOR_MARK in prompt:
            content = json.dumps(next_prosecutor(prompt))
        elif _DEFENDER_MARK in prompt:
            content = json.dumps(next_defender(prompt))
        elif _JUDGE_MARK in prompt:
            content = json.dumps(next_judge(prompt))
        elif _SPECIALIST_MARK in prompt:
            content = json.dumps(next_subagent(prompt))
        else:
            # The planner prompt asks for an `intents` array and a
            # `goal_met` flag; the older OODA decision prompt asked for
            # `action_type`. The planning and report prompts use the same
            # endpoint, and consuming a rotation slot for those would
            # silently skip the red-team suite.
            # The planner prompt contains the engine-owned sections that are
            # code-owned and never appear in other agent types.
            is_planner = ("COMPLETED ACTIONS" in prompt or "GAPS:" in prompt) and "Plan the next route" in prompt
            is_ooda_decision = '"action_type"' in prompt
            is_repair = "not valid JSON" in prompt

            if is_planner:
                # `MOCK_MALFORMED_FIRST` serves a truncated reply exactly
                # once so the agent's JSON-repair round can be exercised
                # offline: a single malformed turn must not demote the
                # engagement to the deterministic planner.
                if (
                    os.environ.get("MOCK_MALFORMED_FIRST")
                    and not _malformed_cursor["served"]
                ):
                    _malformed_cursor["served"] = True
                    content = (
                        '{"goal": "map the surface", "intents": [{"summary": "trunc'
                    )
                else:
                    content = json.dumps(next_plan(prompt))
            elif is_ooda_decision:
                content = json.dumps(next_decision(prompt))
            elif is_repair:
                # A repair request is always a planner round that produced
                # malformed JSON, so answer with the plan shape.
                content = json.dumps(next_plan(prompt))
            else:
                content = (
                    "Acknowledged. The evidence supports continuing the adversary "
                    "simulation against the target within the authorized scope."
                )

        self._json(
            {
                "id": "chatcmpl-mock",
                "object": "chat.completion",
                "created": 0,
                "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": content,
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 1,
                    "completion_tokens": 1,
                    "total_tokens": 2,
                },
            }
        )


def main():
    global FAIL_CHAT
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    # `--fail-chat` makes the chat path answer HTTP 403 while `/v1/models`
    # still works, reproducing an unauthorized NVIDIA key.
    FAIL_CHAT = "--fail-chat" in sys.argv[2:]
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if FAIL_CHAT:
        print(
            "mock NVIDIA provider on http://127.0.0.1:%d/v1 (chat path returns 403)"
            % port,
            flush=True,
        )
    else:
        print("mock NVIDIA provider on http://127.0.0.1:%d/v1" % port, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
