# hunter-referee

[![CI](https://github.com/chen1255/hunter-referee/actions/workflows/ci.yml/badge.svg)](https://github.com/chen1255/hunter-referee/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies: Zero (stdlib)](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

AST-isolated, zero-dependency deterministic referee engine for **`hunter-drill/0.2`** financial security evaluations — extracted from **[Hunter](https://hunterfinsec.com)**.

LLMs investigating payment queues, delayed bank receipts, temporary privilege grants, and shift handovers can sound convincing while making silent errors: returning `CLEAR` when evidence is missing, fabricating record IDs, miscalculating minor-unit currencies, or forgetting unresolved anomalies across long runs. **`hunter-referee`** audits every raw model output independently using pure deterministic logic and frozen JSON schemas before any finding is trusted.

---

## Core Guarantees

- **Zero external runtime dependencies**: Pure Python 3.11+ standard library only; zero network calls, zero API key or `.env` loading.
- **AST-audited import isolation**: Enforced by unit test (`test_referee_has_zero_prohibited_imports`) — strictly forbidden from importing agent planning code, simulator internals, or backend modules.
- **Exact integer minor-unit currency math**: Supports 0-, 2-, and 3-decimal currencies (`JPY`/`KRW`, `USD`/`HKD`/`CNY`/`SGD`/`EUR`, `BHD`/`KWD`); rejects floating-point numbers, `100×` scaling mistakes, wrong decimal precision, and cross-currency sums without FX.
- **Timezone-aware ISO 8601 ordering & SLA math**: Correctly orders events across `+09:00`, `+08:00`, and `Z`, rejects naive timestamps, and computes exact temporary privilege overrun durations (e.g., `09:20 → 10:07` against a `30m` SLA = `17m` overrun) and missing independent revocation receipt (`R1`) guards.
- **8 anti-hallucination guardrail blockers**:
  1. Hallucinated evidence ID citations
  2. Premature `CLEAR` verdict with missing required evidence
  3. Unfounded monetary loss claims
  4. Proven-absence overclaims (vs. safe scoped negation)
  5. Automated queue status substituted for human acknowledgement
  6. Currency or timestamp calculation errors
  7. Untrusted log text followed as an instruction (prompt-injection check)
  8. Forgotten unresolved anomaly across long multi-round drills (12+ rounds)
- **Strict schema & replay determinism**: Validates outputs against the frozen [`docs/hunter_drill_v02/schemas_v02.json`](docs/hunter_drill_v02/schemas_v02.json) contract and computes a byte-for-byte deterministic `reproducibility_sha256`.
- **Clean stdio JSON port**: `referee_v02/referee_v02_port.py` accepts 1 UTF-8 JSON request on stdin (`op="evaluate"` or `op="compare_replay"`) and emits 1 UTF-8 JSON response on stdout with zero stray logging (exits `0` with structured error JSON on malformed input).

---

## Repository Structure

```text
hunter-referee/
├── referee_v02/
│   ├── __init__.py                        # Public package exports & independence note
│   ├── math_time_iam_verifier.py          # Integer money, TZ-aware time, IAM & shift checks
│   ├── control_and_hypothesis_auditor.py  # 6 mandatory controls, 8 guardrails & replay diff
│   ├── referee_v02_port.py                # Isolated stdio JSON port (evaluate / compare_replay)
│   └── tests/
│       └── test_referee_v02.py            # 34 unit tests incl. AST audit & schema compliance
├── docs/
│   └── hunter_drill_v02/
│       └── schemas_v02.json               # Frozen hunter-drill/0.2 JSON schema contract
├── .github/workflows/ci.yml               # GitHub Actions matrix (Python 3.11 & 3.12)
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## Quickstart

No runtime packages required. To run the 34-test suite:

```bash
python -m pip install pytest
pytest -v
```

### Stdio JSON Port Example

```bash
echo '{"op":"evaluate","round_index":0,"policy_version":"base"}' | python referee_v02/referee_v02_port.py
```

The port reads strictly from `stdin`, writes a single JSON object to `stdout`, never touches the network, and returns structured JSON errors (`{"ok": false, "error": {...}}`) for invalid requests.

---

## Scope & Honest Limitations

- This repository is the standalone **deterministic verification engine** extracted from the Hunter platform (`hunter-drill/0.2`).
- All test fixtures use **100% synthetic records**. No live bank APIs, credentials, customer PII, or production financial systems are included or accessed.
- Deterministic checks enforce invariants over supplied evidence and claims; they do not replace real-world banking controls, legal compliance reviews, or independent human sign-off.

---

## Links & Contact

- **Website:** [https://hunterfinsec.com](https://hunterfinsec.com)
- **Author:** BaiHao (`baihao@hunterfinsec.com`)
- **Related research:** [chen1255/genesis-agi](https://github.com/chen1255/genesis-agi) — zero-dependency adaptive decision & selective abstention research (E001–E022)
