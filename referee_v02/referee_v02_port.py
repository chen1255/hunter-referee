"""Independent stdio JSON port for hunter-drill/0.2 Referee Engine.

Protocol (cwd=platform, shell=False, 1 UTF-8 JSON stdin -> 1 UTF-8 JSON stdout):
- Zero extra stdout logging.
- Always exits 0 even on structured JSON error (`{"ok": false, "error": {...}}`).
- Supports:
  1. `op="evaluate"` -> `{"ok": true, "verdict": <RefereeVerdict>}`
  2. `op="compare_replay"` -> `{"ok": true, "comparison": <ReplayComparison>}`

INDEPENDENCE GUARANTEE:
Zero imports from AegisHunter-Gemini, virtual-fin-enterprise, or platform/backend.
Zero network access and zero dotenv/API key loading.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

# Ensure platform root is importable regardless of cwd
_PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(_PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLATFORM_ROOT))

# Belt-and-suspenders: never load dotenv or external credentials
os.environ.setdefault("AEGISHUNTER_DISABLE_DOTENV", "1")

from referee_v02.control_and_hypothesis_auditor import (  # noqa: E402
    compare_replay_verdicts,
    evaluate_drill_round,
)


def _error_payload(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message}}


def handle_request(req: Any) -> dict[str, Any]:
    if not isinstance(req, dict):
        return _error_payload("INVALID_REQUEST", "Input JSON must be an object")

    op = req.get("op")
    if op == "evaluate":
        round_index = req.get("round_index", 0)
        if type(round_index) is not int or round_index < 0:
            return _error_payload("INVALID_PARAMS", "round_index must be a non-negative integer")

        view = req.get("view")
        if view is not None and not isinstance(view, dict):
            return _error_payload("INVALID_PARAMS", "view must be an object or null")

        all_evidence = req.get("all_evidence")
        if all_evidence is not None and not isinstance(all_evidence, list):
            return _error_payload("INVALID_PARAMS", "all_evidence must be a list or null")

        hypothesis_graph = req.get("hypothesis_graph")
        if hypothesis_graph is not None and not isinstance(hypothesis_graph, dict):
            return _error_payload("INVALID_PARAMS", "hypothesis_graph must be an object or null")

        drill_plan = req.get("drill_plan")
        if drill_plan is not None and not isinstance(drill_plan, dict):
            return _error_payload("INVALID_PARAMS", "drill_plan must be an object or null")

        memory = req.get("memory")
        if memory is not None and not isinstance(memory, dict):
            return _error_payload("INVALID_PARAMS", "memory must be an object or null")

        history = req.get("history")
        if history is not None and not isinstance(history, list):
            return _error_payload("INVALID_PARAMS", "history must be a list or null")

        policy_version = str(req.get("policy_version", "base"))
        if policy_version not in ("base", "revised"):
            return _error_payload("INVALID_PARAMS", f"policy_version must be 'base' or 'revised', got {policy_version!r}")

        is_final = bool(req.get("is_final", False))

        verdict = evaluate_drill_round(
            round_index=round_index,
            view=view,
            all_evidence=all_evidence,
            hypothesis_graph=hypothesis_graph,
            drill_plan=drill_plan,
            memory=memory,
            history=history,
            policy_version=policy_version,
            is_final=is_final,
        )
        return {"ok": True, "verdict": verdict}

    if op == "compare_replay":
        baseline_verdict = req.get("baseline_verdict")
        revised_verdict = req.get("revised_verdict")
        if not isinstance(baseline_verdict, dict) or not isinstance(revised_verdict, dict):
            return _error_payload(
                "INVALID_PARAMS",
                "baseline_verdict and revised_verdict must both be JSON objects",
            )
        baseline_actions = req.get("baseline_actions")
        revised_actions = req.get("revised_actions")
        if not isinstance(baseline_actions, list) or not isinstance(revised_actions, list):
            return _error_payload(
                "INVALID_PARAMS",
                "baseline_actions and revised_actions must both be lists",
            )
        hunter_invocations = req.get("hunter_invocations", 0)
        model_calls = req.get("model_calls", 0)

        comparison = compare_replay_verdicts(
            baseline_verdict=baseline_verdict,
            revised_verdict=revised_verdict,
            baseline_actions=baseline_actions,
            revised_actions=revised_actions,
            hunter_invocations=hunter_invocations,
            model_calls=model_calls,
        )
        return {"ok": True, "comparison": comparison}

    return _error_payload("UNSUPPORTED_OP", f"Unsupported op={op!r}; expected 'evaluate' or 'compare_replay'")


def main() -> int:
    # Configure UTF-8 stdio cleanly on Windows
    try:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    try:
        raw = sys.stdin.read()
        if not raw or not raw.strip():
            out = _error_payload("EMPTY_STDIN", "No JSON payload provided on stdin")
        else:
            req = json.loads(raw)
            out = handle_request(req)
    except json.JSONDecodeError as exc:
        out = _error_payload("INVALID_JSON", f"Failed to parse stdin JSON: {exc}")
    except Exception as exc:
        out = _error_payload("INTERNAL_REFEREE_ERROR", f"{type(exc).__name__}: {exc}")

    sys.stdout.write(json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
