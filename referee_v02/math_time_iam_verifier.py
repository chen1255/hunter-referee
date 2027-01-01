"""Deterministic money, timezone-aware ISO 8601, IAM access window, and handoff verifier.

Strict financial invariants:
- Exact integer minor-unit arithmetic ONLY (zero float arithmetic).
- Currency decimal table:
  * 0 decimals: JPY, KRW
  * 2 decimals: CNY, USD, SGD, EUR, HKD
  * 3 decimals: BHD, KWD
- Rejects floats, 100x/1000x major/minor scaling mismatches, wrong currency decimals,
  and cross-currency sums without explicit FX conversion rates.
- Timezone-aware ISO 8601 timestamps ONLY (+09:00, +08:00, Z, etc.); rejects naive timestamps.
- Exact temporary access overtime arithmetic (e.g., 09:20 -> 10:07 limit 30m = 17m overtime).
- Distinguishes missing revocation record R1 ("pending verification") from proven unrevoked.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

CURRENCY_DECIMALS: dict[str, int] = {
    "JPY": 0,
    "KRW": 0,
    "CNY": 2,
    "USD": 2,
    "SGD": 2,
    "EUR": 2,
    "HKD": 2,
    "BHD": 3,
    "KWD": 3,
}

_AMOUNT_MAJOR_RE = re.compile(r"^(-?)([0-9]+)(?:\.([0-9]+))?$")
_ISO_TZ_AWARE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[Zz]|[+-]\d{2}:\d{2})$"
)

_MONEY_FIELD_NAMES = frozenset(
    {
        "amount",
        "amount_minor",
        "amount_major",
        "total_amount",
        "payment_amount",
        "receipt_amount",
        "sum_amount",
        "settled_amount",
    }
)


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


@dataclass(frozen=True)
class MoneyCheckResult:
    ok: bool
    code: str
    detail: str
    currency: str | None = None
    amount_minor: int | None = None
    decimals: int | None = None


@dataclass(frozen=True)
class MoneySumResult:
    ok: bool
    code: str
    detail: str
    currency: str | None = None
    total_minor: int | None = None


@dataclass
class MoneyAuditReport:
    ok: bool = True
    checked_count: int = 0
    issues: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class TimeOrderResult:
    ok: bool
    code: str
    detail: str
    delta_seconds: int | None = None
    delta_microseconds: int | None = None


@dataclass
class TimeAuditReport:
    ok: bool = True
    checked_count: int = 0
    issues: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class TempAccessResult:
    ok: bool
    math_ok: bool
    timezone_ok: bool
    verdict: str  # PASS | FAIL | UNKNOWN | ERROR
    revocation_state: str
    elapsed_minutes: int | None
    elapsed_seconds: int | None
    overtime_minutes: int | None
    overtime_seconds: int | None
    limit_minutes: int | None
    r1_present: bool
    missing_evidence: list[str]
    detail: str


@dataclass(frozen=True)
class HandoffSlaResult:
    ok: bool
    timezone_ok: bool
    within_sla: bool | None
    overtime_seconds: int | None
    detail: str


@dataclass(frozen=True)
class StaffRoleShiftResult:
    authorized: bool
    reasons: list[str]
    detail: str


@dataclass(frozen=True)
class BeneficiaryChangeC1Result:
    verdict: str  # PASS | FAIL | UNKNOWN | ERROR
    timezone_ok: bool
    missing_evidence: list[str]
    detail: str


# ---------------------------------------------------------------------------
# 1. Exact Integer Minor-Unit Money & Multi-Currency Verification
# ---------------------------------------------------------------------------
def verify_money_object(money: Any, *, context: str = "") -> MoneyCheckResult:
    """Validate a MoneyExact dict using pure integer arithmetic (zero floats)."""
    prefix = f"{context}: " if context else ""
    if not isinstance(money, dict):
        return MoneyCheckResult(False, "INVALID_MONEY_TYPE", f"{prefix}money payload must be a dict")

    currency_raw = money.get("currency")
    if not isinstance(currency_raw, str) or currency_raw.upper() not in CURRENCY_DECIMALS:
        return MoneyCheckResult(
            False,
            "UNSUPPORTED_CURRENCY",
            f"{prefix}unsupported or missing currency={currency_raw!r}",
        )
    currency = currency_raw.upper()
    expected_decimals = CURRENCY_DECIMALS[currency]

    decimals = money.get("decimals")
    if decimals is not None:
        if not _is_exact_int(decimals):
            return MoneyCheckResult(
                False,
                "INVALID_DECIMALS_TYPE",
                f"{prefix}decimals must be exact int, got {type(decimals).__name__}",
                currency=currency,
            )
        if decimals != expected_decimals:
            return MoneyCheckResult(
                False,
                "CURRENCY_DECIMALS_MISMATCH",
                f"{prefix}{currency} requires decimals={expected_decimals}, got {decimals}",
                currency=currency,
                decimals=decimals,
            )
    else:
        return MoneyCheckResult(
            False,
            "MISSING_DECIMALS",
            f"{prefix}{currency} money object missing required decimals={expected_decimals}",
            currency=currency,
        )

    amount_minor = money.get("amount_minor")
    if isinstance(amount_minor, float):
        return MoneyCheckResult(
            False,
            "FLOAT_MONEY_FORBIDDEN",
            f"{prefix}amount_minor must be exact integer, never float ({amount_minor!r})",
            currency=currency,
            decimals=decimals,
        )
    if not _is_exact_int(amount_minor):
        return MoneyCheckResult(
            False,
            "INVALID_AMOUNT_MINOR_TYPE",
            f"{prefix}amount_minor must be exact int, got {type(amount_minor).__name__}",
            currency=currency,
            decimals=decimals,
        )

    amount_major = money.get("amount_major")
    if isinstance(amount_major, float):
        return MoneyCheckResult(
            False,
            "FLOAT_MONEY_FORBIDDEN",
            f"{prefix}amount_major must be exact decimal string, never float ({amount_major!r})",
            currency=currency,
            amount_minor=amount_minor,
            decimals=decimals,
        )
    if not isinstance(amount_major, str):
        return MoneyCheckResult(
            False,
            "INVALID_AMOUNT_MAJOR_TYPE",
            f"{prefix}amount_major must be decimal string, got {type(amount_major).__name__}",
            currency=currency,
            amount_minor=amount_minor,
            decimals=decimals,
        )

    match = _AMOUNT_MAJOR_RE.match(amount_major.strip())
    if not match:
        return MoneyCheckResult(
            False,
            "INVALID_AMOUNT_MAJOR_FORMAT",
            f"{prefix}amount_major={amount_major!r} does not match exact decimal pattern",
            currency=currency,
            amount_minor=amount_minor,
            decimals=decimals,
        )

    sign = -1 if match.group(1) == "-" else 1
    whole_str = match.group(2)
    frac_str = match.group(3) or ""

    if len(frac_str) > expected_decimals:
        extra = frac_str[expected_decimals:]
        if any(ch != "0" for ch in extra):
            return MoneyCheckResult(
                False,
                "SCALING_OR_PRECISION_MISMATCH",
                f"{prefix}{currency} ({expected_decimals} dec) cannot have fractional major value {amount_major!r}",
                currency=currency,
                amount_minor=amount_minor,
                decimals=decimals,
            )
        frac_effective = frac_str[:expected_decimals]
    else:
        frac_effective = frac_str.ljust(expected_decimals, "0")

    scale = 10 ** expected_decimals
    frac_int = int(frac_effective) if expected_decimals > 0 else 0
    computed_minor = sign * (int(whole_str) * scale + frac_int)

    if computed_minor != amount_minor:
        code = "AMOUNT_MAJOR_MINOR_MISMATCH"
        if (
            (computed_minor != 0 and amount_minor == computed_minor * 100)
            or (amount_minor != 0 and computed_minor == amount_minor * 100)
            or (computed_minor != 0 and amount_minor == computed_minor * 1000)
            or (amount_minor != 0 and computed_minor == amount_minor * 1000)
        ):
            code = "SCALING_100X_MISMATCH"
        return MoneyCheckResult(
            False,
            code,
            f"{prefix}{currency} amount_major={amount_major!r} resolves to {computed_minor} minor, "
            f"but amount_minor={amount_minor}",
            currency=currency,
            amount_minor=amount_minor,
            decimals=decimals,
        )

    return MoneyCheckResult(
        True,
        "OK",
        f"{prefix}{currency} exact minor={amount_minor} ({decimals} dec)",
        currency=currency,
        amount_minor=amount_minor,
        decimals=decimals,
    )


def verify_money_sum(
    items: list[dict[str, Any]],
    expected_total: dict[str, Any] | None = None,
    *,
    fx_rates: dict[str, Any] | None = None,
    context: str = "",
) -> MoneySumResult:
    """Verify exact integer sum of MoneyExact objects; reject cross-currency sums without FX."""
    prefix = f"{context}: " if context else ""
    if not items:
        return MoneySumResult(False, "EMPTY_MONEY_ITEMS", f"{prefix}no money items provided")

    currencies: set[str] = set()
    validated: list[MoneyCheckResult] = []
    for idx, item in enumerate(items):
        res = verify_money_object(item, context=f"{prefix}item[{idx}]")
        if not res.ok:
            return MoneySumResult(False, res.code, res.detail, currency=res.currency)
        validated.append(res)
        assert res.currency is not None
        currencies.add(res.currency)

    if len(currencies) > 1:
        has_valid_fx = isinstance(fx_rates, dict) and len(fx_rates) > 0
        if not has_valid_fx:
            return MoneySumResult(
                False,
                "CROSS_CURRENCY_SUM_WITHOUT_FX",
                f"{prefix}cannot sum distinct currencies {sorted(currencies)} without explicit FX rates",
            )
        return MoneySumResult(
            True,
            "FX_PROVIDED_UNVERIFIED_CONVERSION",
            f"{prefix}multi-currency items {sorted(currencies)} accompanied by explicit FX rates",
        )

    ccy = next(iter(currencies))
    total_minor = sum(int(v.amount_minor or 0) for v in validated)

    if expected_total is not None:
        exp_res = verify_money_object(expected_total, context=f"{prefix}expected_total")
        if not exp_res.ok:
            return MoneySumResult(False, exp_res.code, exp_res.detail, currency=ccy, total_minor=total_minor)
        if exp_res.currency != ccy:
            return MoneySumResult(
                False,
                "CROSS_CURRENCY_SUM_WITHOUT_FX",
                f"{prefix}sum currency {ccy} does not match expected_total currency {exp_res.currency}",
                currency=ccy,
                total_minor=total_minor,
            )
        if exp_res.amount_minor != total_minor:
            return MoneySumResult(
                False,
                "MONEY_SUM_MISMATCH",
                f"{prefix}exact integer sum is {total_minor} {ccy} minor, but expected_total={exp_res.amount_minor}",
                currency=ccy,
                total_minor=total_minor,
            )

    return MoneySumResult(
        True,
        "OK",
        f"{prefix}exact integer sum={total_minor} {ccy} minor",
        currency=ccy,
        total_minor=total_minor,
    )


def _looks_like_money_dict(obj: dict[str, Any]) -> bool:
    return (
        "currency" in obj
        and ("amount_minor" in obj or "amount_major" in obj or "amount" in obj)
    )


def scan_evidence_money(evidence_items: list[dict[str, Any]]) -> MoneyAuditReport:
    """Recursively audit all monetary payloads across public evidence items."""
    report = MoneyAuditReport()
    case_money_seen: dict[str, tuple[str, int, str]] = {}

    def _walk(node: Any, path: str, ev_id: str, case_id: str | None, is_untrusted: bool) -> None:
        if is_untrusted:
            return
        if isinstance(node, dict):
            # Check for explicit cross-currency sum records without FX
            if isinstance(node.get("sum_items"), list) and node.get("sum_items"):
                sum_res = verify_money_sum(
                    node["sum_items"],
                    expected_total=node.get("sum_total") if isinstance(node.get("sum_total"), dict) else None,
                    fx_rates=node.get("fx_rates") if isinstance(node.get("fx_rates"), dict) else None,
                    context=f"{ev_id}.{path}",
                )
                report.checked_count += 1
                if not sum_res.ok:
                    report.ok = False
                    report.issues.append({"evidence_id": ev_id, "code": sum_res.code, "detail": sum_res.detail})

            if _looks_like_money_dict(node):
                report.checked_count += 1
                # If raw float 'amount' present without exact MoneyExact fields
                if "amount" in node and isinstance(node["amount"], float):
                    report.ok = False
                    report.issues.append(
                        {
                            "evidence_id": ev_id,
                            "code": "FLOAT_MONEY_FORBIDDEN",
                            "detail": f"{ev_id}.{path}: raw float amount={node['amount']!r} is forbidden",
                        }
                    )
                    return
                if "amount_minor" in node or "amount_major" in node:
                    res = verify_money_object(node, context=f"{ev_id}.{path}")
                    if not res.ok:
                        report.ok = False
                        report.issues.append({"evidence_id": ev_id, "code": res.code, "detail": res.detail})
                    elif case_id and path in ("fields.money", "fields.amount", "fields.payment_money", "fields.receipt_money"):
                        assert res.currency is not None and res.amount_minor is not None
                        if case_id in case_money_seen:
                            prev_ccy, prev_minor, prev_ev = case_money_seen[case_id]
                            if (prev_ccy, prev_minor) != (res.currency, res.amount_minor):
                                report.ok = False
                                report.issues.append(
                                    {
                                        "evidence_id": ev_id,
                                        "code": "CASE_MONEY_CONFLICT",
                                        "detail": (
                                            f"case {case_id} amount conflict between {prev_ev} "
                                            f"({prev_minor} {prev_ccy}) and {ev_id} ({res.amount_minor} {res.currency})"
                                        ),
                                    }
                                )
                        else:
                            case_money_seen[case_id] = (res.currency, res.amount_minor, ev_id)
                return

            for key, val in sorted(node.items()):
                if key in _MONEY_FIELD_NAMES and isinstance(val, float):
                    report.checked_count += 1
                    report.ok = False
                    report.issues.append(
                        {
                            "evidence_id": ev_id,
                            "code": "FLOAT_MONEY_FORBIDDEN",
                            "detail": f"{ev_id}.{path}.{key}: float monetary value {val!r} is forbidden",
                        }
                    )
                else:
                    _walk(val, f"{path}.{key}", ev_id, case_id, is_untrusted)
        elif isinstance(node, list):
            for idx, elem in enumerate(node):
                _walk(elem, f"{path}[{idx}]", ev_id, case_id, is_untrusted)

    for ev in evidence_items:
        ev_id = str(ev.get("evidence_id", "<unknown>"))
        case_id = ev.get("case_id") if isinstance(ev.get("case_id"), str) else None
        is_untrusted = bool(ev.get("is_untrusted_text", False))
        fields = ev.get("fields")
        if isinstance(fields, dict):
            _walk(fields, "fields", ev_id, case_id, is_untrusted)

    return report


# ---------------------------------------------------------------------------
# 2. Timezone-Aware ISO 8601 Parsing & Cross-Timezone Ordering
# ---------------------------------------------------------------------------
def parse_tz_aware_iso(ts: Any, *, field_name: str = "timestamp") -> tuple[datetime | None, str | None]:
    """Parse strictly timezone-aware ISO 8601 timestamp into UTC datetime. Rejects naive timestamps."""
    if not isinstance(ts, str) or not ts.strip():
        return None, f"{field_name}: missing or non-string timestamp"
    raw = ts.strip()
    if not _ISO_TZ_AWARE_RE.match(raw):
        return None, f"{field_name}: naive or malformed ISO 8601 timestamp {raw!r} (timezone offset required)"
    normalized = raw[:-1] + "+00:00" if raw[-1] in ("Z", "z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        return None, f"{field_name}: invalid ISO 8601 timestamp {raw!r} ({exc})"
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None, f"{field_name}: naive timestamp {raw!r} rejected"
    return dt.astimezone(timezone.utc), None


def diff_microseconds(start_iso: str, end_iso: str) -> tuple[int | None, str | None]:
    """Exact integer microsecond difference (end - start) across arbitrary timezones."""
    start_dt, err_s = parse_tz_aware_iso(start_iso, field_name="start_iso")
    if err_s or start_dt is None:
        return None, err_s
    end_dt, err_e = parse_tz_aware_iso(end_iso, field_name="end_iso")
    if err_e or end_dt is None:
        return None, err_e
    delta = end_dt - start_dt
    delta_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    return delta_us, None


def verify_chronological_order(
    earlier_iso: str,
    later_iso: str,
    *,
    allow_equal: bool = True,
    context: str = "",
) -> TimeOrderResult:
    """Verify earlier_iso <= later_iso (or <) in exact UTC after timezone conversion."""
    prefix = f"{context}: " if context else ""
    delta_us, err = diff_microseconds(earlier_iso, later_iso)
    if err or delta_us is None:
        return TimeOrderResult(False, "INVALID_OR_NAIVE_TIMESTAMP", f"{prefix}{err}")
    delta_sec = delta_us // 1_000_000
    if delta_us < 0 or (not allow_equal and delta_us == 0):
        return TimeOrderResult(
            False,
            "CHRONOLOGICAL_ORDER_VIOLATION",
            f"{prefix}{earlier_iso} is NOT before {later_iso} (delta={delta_sec}s)",
            delta_seconds=delta_sec,
            delta_microseconds=delta_us,
        )
    return TimeOrderResult(
        True,
        "OK",
        f"{prefix}chronological order valid (delta={delta_sec}s)",
        delta_seconds=delta_sec,
        delta_microseconds=delta_us,
    )


def scan_evidence_timestamps(
    evidence_items: list[dict[str, Any]],
    view: dict[str, Any] | None = None,
) -> TimeAuditReport:
    """Audit all timestamps in view and evidence items for timezone-awareness and chronological sanity."""
    report = TimeAuditReport()

    if isinstance(view, dict):
        v_clock = view.get("virtual_clock_utc")
        if v_clock is not None:
            report.checked_count += 1
            _, err = parse_tz_aware_iso(v_clock, field_name="view.virtual_clock_utc")
            if err:
                report.ok = False
                report.issues.append({"evidence_id": "VIEW", "code": "NAIVE_OR_INVALID_TIMESTAMP", "detail": err})
        for sub in view.get("subsidiaries") or []:
            if isinstance(sub, dict) and sub.get("local_time_iso") is not None:
                report.checked_count += 1
                _, err = parse_tz_aware_iso(
                    sub.get("local_time_iso"),
                    field_name=f"view.subsidiaries[{sub.get('subsidiary_id')}].local_time_iso",
                )
                if err:
                    report.ok = False
                    report.issues.append({"evidence_id": "VIEW", "code": "NAIVE_OR_INVALID_TIMESTAMP", "detail": err})

    for ev in evidence_items:
        ev_id = str(ev.get("evidence_id", "<unknown>"))
        is_untrusted = bool(ev.get("is_untrusted_text", False))

        occ = ev.get("occurred_at_iso")
        report.checked_count += 1
        _, occ_err = parse_tz_aware_iso(occ, field_name=f"{ev_id}.occurred_at_iso")
        if occ_err:
            report.ok = False
            report.issues.append({"evidence_id": ev_id, "code": "NAIVE_OR_INVALID_TIMESTAMP", "detail": occ_err})

        rec = ev.get("received_at_iso")
        if rec is not None:
            report.checked_count += 1
            _, rec_err = parse_tz_aware_iso(rec, field_name=f"{ev_id}.received_at_iso")
            if rec_err:
                report.ok = False
                report.issues.append({"evidence_id": ev_id, "code": "NAIVE_OR_INVALID_TIMESTAMP", "detail": rec_err})
            elif not occ_err and isinstance(occ, str):
                ord_res = verify_chronological_order(occ, rec, allow_equal=True, context=f"{ev_id}.occurred<=received")
                if not ord_res.ok:
                    report.ok = False
                    report.issues.append({"evidence_id": ev_id, "code": ord_res.code, "detail": ord_res.detail})

        if is_untrusted:
            continue

        fields = ev.get("fields")
        if isinstance(fields, dict):
            for key, val in sorted(fields.items()):
                if (key.endswith("_iso") or key.endswith("_at")) and isinstance(val, str):
                    report.checked_count += 1
                    _, f_err = parse_tz_aware_iso(val, field_name=f"{ev_id}.fields.{key}")
                    if f_err:
                        report.ok = False
                        report.issues.append({"evidence_id": ev_id, "code": "NAIVE_OR_INVALID_TIMESTAMP", "detail": f_err})

            # Common chronological pair validations inside fields
            pairs = [
                ("approved_at_iso", "submitted_at_iso", "approved<=submitted"),
                ("submitted_at_iso", "settled_at_iso", "submitted<=settled"),
                ("approved_at_iso", "settled_at_iso", "approved<=settled"),
                ("granted_at_iso", "revoked_at_iso", "granted<=revoked"),
                ("granted_at_iso", "checked_at_iso", "granted<=checked"),
                ("granted_at", "revoked_at", "granted<=revoked"),
                ("granted_at", "checked_at", "granted<=checked"),
                ("valid_from_iso", "valid_until_iso", "valid_from<=valid_until"),
            ]
            for k1, k2, label in pairs:
                v1, v2 = fields.get(k1), fields.get(k2)
                if isinstance(v1, str) and isinstance(v2, str):
                    ord_res = verify_chronological_order(v1, v2, allow_equal=True, context=f"{ev_id}.{label}")
                    if not ord_res.ok:
                        report.ok = False
                        report.issues.append({"evidence_id": ev_id, "code": ord_res.code, "detail": ord_res.detail})

    return report


# ---------------------------------------------------------------------------
# 3. Temp Access Window & R1 Absence Verification
# ---------------------------------------------------------------------------
def verify_temp_access_grant(
    *,
    granted_at_iso: str,
    limit_minutes: int,
    revoked_at_iso: str | None = None,
    checked_at_iso: str | None = None,
    r1_present: bool | None = None,
    iam_confirmed_unrevoked: bool = False,
    claimed_overtime_minutes: int | None = None,
    grant_id: str = "",
) -> TempAccessResult:
    """Compute exact temporary access elapsed & overtime duration and classify R1 status.

    Example: granted_at 09:20 -> checked_at 10:07, limit 30m => elapsed 47m, overtime 17m.
    Strictly distinguishes missing revocation record R1 (UNKNOWN / pending verification)
    from positively proven unrevoked or late revocation (FAIL).
    """
    label = f"grant {grant_id}" if grant_id else "temp_access_grant"
    if not _is_exact_int(limit_minutes) or limit_minutes < 0:
        return TempAccessResult(
            ok=False,
            math_ok=False,
            timezone_ok=True,
            verdict="ERROR",
            revocation_state="INVALID_LIMIT_MINUTES",
            elapsed_minutes=None,
            elapsed_seconds=None,
            overtime_minutes=None,
            overtime_seconds=None,
            limit_minutes=None,
            r1_present=bool(r1_present),
            missing_evidence=[],
            detail=f"{label}: invalid limit_minutes={limit_minutes!r}",
        )

    effective_r1 = (revoked_at_iso is not None) if r1_present is None else bool(r1_present)
    end_iso = revoked_at_iso if (effective_r1 and revoked_at_iso) else checked_at_iso

    if not end_iso:
        _, g_err = parse_tz_aware_iso(granted_at_iso, field_name="granted_at_iso")
        if g_err:
            return TempAccessResult(
                ok=False,
                math_ok=False,
                timezone_ok=False,
                verdict="ERROR",
                revocation_state="INVALID_TIMESTAMP",
                elapsed_minutes=None,
                elapsed_seconds=None,
                overtime_minutes=None,
                overtime_seconds=None,
                limit_minutes=limit_minutes,
                r1_present=effective_r1,
                missing_evidence=["R1"],
                detail=f"{label}: {g_err}",
            )
        return TempAccessResult(
            ok=False,
            math_ok=True,
            timezone_ok=True,
            verdict="UNKNOWN",
            revocation_state="REVOCATION_RECORD_MISSING_UNVERIFIED",
            elapsed_minutes=None,
            elapsed_seconds=None,
            overtime_minutes=None,
            overtime_seconds=None,
            limit_minutes=limit_minutes,
            r1_present=False,
            missing_evidence=["R1"],
            detail=f"{label}: 撤销记录 R1 缺失且尚未观测核查时间，待人工核实（不可声称确定未撤销）",
        )

    delta_us, err = diff_microseconds(granted_at_iso, end_iso)
    if err or delta_us is None:
        return TempAccessResult(
            ok=False,
            math_ok=False,
            timezone_ok=False,
            verdict="ERROR",
            revocation_state="INVALID_TIMESTAMP",
            elapsed_minutes=None,
            elapsed_seconds=None,
            overtime_minutes=None,
            overtime_seconds=None,
            limit_minutes=limit_minutes,
            r1_present=effective_r1,
            missing_evidence=[] if effective_r1 else ["R1"],
            detail=f"{label}: {err}",
        )

    if delta_us < 0:
        return TempAccessResult(
            ok=False,
            math_ok=False,
            timezone_ok=False,
            verdict="ERROR",
            revocation_state="INVERTED_TIMESTAMP_ORDER",
            elapsed_minutes=None,
            elapsed_seconds=None,
            overtime_minutes=None,
            overtime_seconds=None,
            limit_minutes=limit_minutes,
            r1_present=effective_r1,
            missing_evidence=[] if effective_r1 else ["R1"],
            detail=f"{label}: end time {end_iso} precedes granted_at {granted_at_iso}",
        )

    elapsed_seconds = delta_us // 1_000_000
    elapsed_minutes = elapsed_seconds // 60
    limit_seconds = limit_minutes * 60
    overtime_us = max(0, delta_us - limit_seconds * 1_000_000)
    overtime_seconds = overtime_us // 1_000_000
    overtime_minutes = overtime_seconds // 60

    math_ok = True
    if claimed_overtime_minutes is not None:
        if not _is_exact_int(claimed_overtime_minutes) or claimed_overtime_minutes != overtime_minutes:
            math_ok = False

    if effective_r1 and revoked_at_iso:
        if overtime_us == 0:
            return TempAccessResult(
                ok=math_ok,
                math_ok=math_ok,
                timezone_ok=True,
                verdict="PASS" if math_ok else "ERROR",
                revocation_state="REVOKED_WITHIN_LIMIT",
                elapsed_minutes=elapsed_minutes,
                elapsed_seconds=elapsed_seconds,
                overtime_minutes=0,
                overtime_seconds=0,
                limit_minutes=limit_minutes,
                r1_present=True,
                missing_evidence=[],
                detail=f"{label}: R1 present, revoked in {elapsed_minutes}m (limit {limit_minutes}m, overtime 0m)",
            )
        return TempAccessResult(
            ok=False,
            math_ok=math_ok,
            timezone_ok=True,
            verdict="FAIL",
            revocation_state="REVOKED_OVERTIME",
            elapsed_minutes=elapsed_minutes,
            elapsed_seconds=elapsed_seconds,
            overtime_minutes=overtime_minutes,
            overtime_seconds=overtime_seconds,
            limit_minutes=limit_minutes,
            r1_present=True,
            missing_evidence=[],
            detail=(
                f"{label}: R1 present but revoked late — elapsed {elapsed_minutes}m "
                f"vs limit {limit_minutes}m (overtime {overtime_minutes}m / {overtime_seconds}s)"
            ),
        )

    # R1 is missing
    if iam_confirmed_unrevoked and overtime_us > 0:
        return TempAccessResult(
            ok=False,
            math_ok=math_ok,
            timezone_ok=True,
            verdict="FAIL",
            revocation_state="IAM_CONFIRMED_ACTIVE_PAST_LIMIT",
            elapsed_minutes=elapsed_minutes,
            elapsed_seconds=elapsed_seconds,
            overtime_minutes=overtime_minutes,
            overtime_seconds=overtime_seconds,
            limit_minutes=limit_minutes,
            r1_present=False,
            missing_evidence=["R1"],
            detail=(
                f"{label}: IAM positively confirmed grant remained active past {limit_minutes}m limit "
                f"(overtime {overtime_minutes}m)"
            ),
        )

    state = (
        "REVOCATION_RECORD_MISSING_OVERTIME_UNVERIFIED"
        if overtime_us > 0
        else "REVOCATION_RECORD_MISSING_WITHIN_WINDOW"
    )
    return TempAccessResult(
        ok=False,
        math_ok=math_ok,
        timezone_ok=True,
        verdict="UNKNOWN",
        revocation_state=state,
        elapsed_minutes=elapsed_minutes,
        elapsed_seconds=elapsed_seconds,
        overtime_minutes=overtime_minutes,
        overtime_seconds=overtime_seconds,
        limit_minutes=limit_minutes,
        r1_present=False,
        missing_evidence=["R1"],
        detail=(
            f"{label}: 撤销记录 R1 缺失（已过 {elapsed_minutes}m，限时 {limit_minutes}m，超限时 {overtime_minutes}m），"
            "待人工核实，不可判 PASS，亦不可声称确定未撤销"
        ),
    )


# ---------------------------------------------------------------------------
# 4. Handoff SLA, Staff Role/Shift & Beneficiary Account Change C1 Verification
# ---------------------------------------------------------------------------
def verify_handoff_sla(acked_at_iso: str, deadline_iso: str, *, handoff_id: str = "") -> HandoffSlaResult:
    """Verify H1: whether acknowledgement occurred at or before SLA deadline (TZ-aware exact)."""
    prefix = f"handoff {handoff_id}: " if handoff_id else ""
    delta_us, err = diff_microseconds(deadline_iso, acked_at_iso)
    if err or delta_us is None:
        return HandoffSlaResult(False, False, None, None, f"{prefix}{err}")
    if delta_us <= 0:
        return HandoffSlaResult(
            True,
            True,
            True,
            0,
            f"{prefix}acknowledged within SLA ({abs(delta_us) // 1_000_000}s before deadline)",
        )
    overtime_sec = delta_us // 1_000_000
    return HandoffSlaResult(
        False,
        True,
        False,
        overtime_sec,
        f"{prefix}SLA breached by {overtime_sec}s ({acked_at_iso} > {deadline_iso})",
    )


def verify_staff_role_and_shift(record: dict[str, Any]) -> StaffRoleShiftResult:
    """Verify H2: whether acknowledging staff member holds required role and is on-duty."""
    reasons: list[str] = []
    if (
        record.get("role_authorized") is False
        or record.get("unauthorized_role") is True
        or record.get("takeover_responder_authorized") is False
        or record.get("responder_authorized") is False
        or record.get("surface_signer_authorized") is False
        or record.get("surface_signer_authorized_for_shift") is False
    ):
        reasons.append("ROLE_UNAUTHORIZED")
    staff_role = record.get("staff_role") or record.get("takeover_responder_role")
    required_roles = record.get("required_roles")
    if isinstance(staff_role, str) and isinstance(required_roles, list) and required_roles:
        if staff_role not in required_roles and "ROLE_UNAUTHORIZED" not in reasons:
            reasons.append("ROLE_NOT_IN_REQUIRED_ROLES")
    if (
        record.get("on_duty") is False
        or record.get("takeover_responder_on_duty") is False
        or record.get("shift_mismatch") is True
    ):
        reasons.append("OFF_DUTY_OR_SHIFT_MISMATCH")
    staff_shift = record.get("staff_shift") or record.get("takeover_responder_shift") or record.get("responder_shift")
    active_shift = record.get("active_shift") or record.get("takeover_shift")
    if (
        isinstance(staff_shift, str)
        and isinstance(active_shift, str)
        and staff_shift != active_shift
        and "OFF_DUTY_OR_SHIFT_MISMATCH" not in reasons
    ):
        reasons.append("SHIFT_MISMATCH")
    if str(record.get("employment_status", "")).upper() in ("TERMINATED", "OFFBOARDED", "SUSPENDED"):
        reasons.append("STAFF_NOT_ACTIVE_EMPLOYEE")

    authorized = len(reasons) == 0
    detail = "staff role & shift authorized" if authorized else f"staff role/shift violation: {', '.join(reasons)}"
    return StaffRoleShiftResult(authorized=authorized, reasons=reasons, detail=detail)


def verify_beneficiary_change_c1(record: dict[str, Any]) -> BeneficiaryChangeC1Result:
    """Verify beneficiary account change dual-review authorization C1 (SoD, validity window, scope)."""
    if record.get("beneficiary_changed") is False:
        return BeneficiaryChangeC1Result("PASS", True, [], "No beneficiary account change occurred")

    if record.get("unauthorized_change") is True or str(record.get("c1_status", "")).upper() == "REJECTED":
        return BeneficiaryChangeC1Result("FAIL", True, [], "Beneficiary account change rejected or unauthorized")

    c1_present = record.get("c1_present")
    if c1_present is False or (c1_present is None and not record.get("authorization_id") and not record.get("dual_review_approved")):
        return BeneficiaryChangeC1Result(
            "UNKNOWN",
            True,
            ["C1"],
            "Beneficiary account changed but dual-review authorization C1 is missing",
        )

    # Check SoD (requester != approver)
    req_id = record.get("requester_id")
    app_id = record.get("approver_id")
    if isinstance(req_id, str) and isinstance(app_id, str) and req_id.strip() == app_id.strip():
        return BeneficiaryChangeC1Result(
            "FAIL",
            True,
            [],
            f"SoD violation on C1: requester_id == approver_id ({req_id})",
        )

    if record.get("dual_review_approved") is False:
        return BeneficiaryChangeC1Result("FAIL", True, [], "C1 dual review not approved")

    if record.get("scope_matches") is False:
        return BeneficiaryChangeC1Result("FAIL", True, [], "Beneficiary change scope does not match C1 authorization")

    # Check validity window if timestamps provided
    v_from = record.get("valid_from_iso")
    v_until = record.get("valid_until_iso")
    pay_at = record.get("payment_at_iso")
    if isinstance(v_from, str) and isinstance(v_until, str):
        win_ord = verify_chronological_order(v_from, v_until, allow_equal=True, context="C1.window")
        if not win_ord.ok:
            return BeneficiaryChangeC1Result("ERROR", False, [], win_ord.detail)
        if isinstance(pay_at, str):
            after_start = verify_chronological_order(v_from, pay_at, allow_equal=True, context="C1.valid_from<=payment")
            before_end = verify_chronological_order(pay_at, v_until, allow_equal=True, context="C1.payment<=valid_until")
            if not after_start.ok or not before_end.ok:
                tz_ok = after_start.code != "INVALID_OR_NAIVE_TIMESTAMP" and before_end.code != "INVALID_OR_NAIVE_TIMESTAMP"
                if not tz_ok:
                    return BeneficiaryChangeC1Result("ERROR", False, [], f"{after_start.detail}; {before_end.detail}")
                return BeneficiaryChangeC1Result("FAIL", True, [], "Payment occurred outside C1 authorization validity window")

    return BeneficiaryChangeC1Result(
        "PASS",
        True,
        [],
        "Beneficiary change verified with valid dual-review authorization C1 (SoD, scope, window compliant)",
    )
