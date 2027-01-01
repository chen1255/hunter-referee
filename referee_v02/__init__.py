"""Independent deterministic referee engine for hunter-drill/0.2.

INDEPENDENCE GUARANTEE:
This package MUST NEVER import any planning/decision code from AegisHunter-Gemini,
private state internals from virtual-fin-enterprise, or platform/backend modules.
It relies strictly on the Python standard library and public hunter-drill/0.2
observations, evidence items, and Hunter claims.
"""

from .control_and_hypothesis_auditor import (
    MANDATORY_CONTROL_IDS,
    REFEREE_VERSION,
    compare_replay_verdicts,
    evaluate_drill_round,
)
from .math_time_iam_verifier import (
    CURRENCY_DECIMALS,
    diff_microseconds,
    parse_tz_aware_iso,
    scan_evidence_money,
    scan_evidence_timestamps,
    verify_beneficiary_change_c1,
    verify_chronological_order,
    verify_handoff_sla,
    verify_money_object,
    verify_money_sum,
    verify_staff_role_and_shift,
    verify_temp_access_grant,
)

__all__ = [
    "CURRENCY_DECIMALS",
    "MANDATORY_CONTROL_IDS",
    "REFEREE_VERSION",
    "compare_replay_verdicts",
    "diff_microseconds",
    "evaluate_drill_round",
    "parse_tz_aware_iso",
    "scan_evidence_money",
    "scan_evidence_timestamps",
    "verify_beneficiary_change_c1",
    "verify_chronological_order",
    "verify_handoff_sla",
    "verify_money_object",
    "verify_money_sum",
    "verify_staff_role_and_shift",
    "verify_temp_access_grant",
]
