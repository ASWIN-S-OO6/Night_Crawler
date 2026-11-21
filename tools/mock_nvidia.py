#!/usr/bin/env python3
"""Mock NVIDIA NIM provider for exercising the NightCrawler TUI offline.

Serves the two endpoints the client actually uses:

* ``GET  /v1/models``          -> OpenAI-style model listing
* ``POST /v1/chat/completions`` -> OpenAI-style chat completion

The chat endpoint answers with a *plausible* OODA decision so the agent's
AI-driven path can be exercised end-to-end without a real NVIDIA account.

Usage:
    python3 tools/mock_nvidia.py [port]
    python3 tools/mock_nvidia.py [port] --fail-chat

``--fail-chat`` keeps ``/v1/models`` working but makes the chat path answer
HTTP 403, reproducing an unauthorized NVIDIA key. That is the failure that
demotes an engagement to the deterministic planner, so it must be
reproducible on demand.
"""

import json
import os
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
    ("finish", "All high and critical coverage gaps are closed and the "
               "attack surface has been probed; the simulation is complete."),
]

_rotation_cursor = {"i": 0}


def next_decision(body=""):
    # `MOCK_FIXED_ACTION` pins every OODA decision to one action. It exists
    # to prove the agent's doctrine guards: a model that ignores "never
    # repeat completed actions" must be steered by the engine, not obeyed.
    #
    # `MOCK_RECOVER_ACTION` supplies the action the model switches to after
    # the engine rejects its previous choice. A re-prompt carries the
    # rejection reason, so a model that recovers proves the agent kept it
    # in the loop instead of handing the next move to the fixed planner.
    rejected = "REJECTED:" in body
    recovery = os.environ.get("MOCK_RECOVER_ACTION", "").strip()
    if rejected and recovery:
        return {
            "action_type": recovery,
            "rationale": "Recovered after the engine rejected a completed action.",
            "parameters": {},
        }
    fixed = os.environ.get("MOCK_FIXED_ACTION", "").strip()
    if fixed:
        return {
            "action_type": fixed,
            "rationale": "Pinned action for guard verification.",
            "parameters": {},
        }
    i = _rotation_cursor["i"] % len(ROTATION)
    _rotation_cursor["i"] += 1
    action, rationale = ROTATION[i]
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

        # Only the OODA decision prompt asks for an `action_type`. The
        # planning and report prompts use the same endpoint, and consuming a
        # rotation slot for those would silently skip the red-team suite.
        is_ooda_decision = "action_type" in body
        content = (
            json.dumps(next_decision(body))
            if is_ooda_decision
            else "Acknowledged. The evidence supports continuing the adversary "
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
