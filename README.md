# ExoAI | Structured data protection for AI requests

**Founder:** Aiganym Tulebayeva, Astana IT University.

ExoAI is a research prototype for a text-only subset of the OpenAI Chat Completions API. It explores a question relevant to data loss prevention (DLP) in Kazakhstan: can deterministic validation reduce unnecessary masking of business references while retaining detection of structured identifiers?

On a small synthetic dataset, the gateway’s detection engine returned **9 false positives versus 27** for a regex baseline. Both detected **54 of 72** labelled occurrences. The [experiment](#preliminary-experiment) describes the repeated templates and the limits of this comparison.

The gateway recognizes candidate individual and business identification numbers (IIN/ЖСН and BIN/БСН), Kazakhstan-format IBANs, payment cards, email addresses and phone numbers. It uses structural heuristics and Modulus-11 for IIN/BIN and Luhn for cards. IBAN matching is format-only. A checksum does not establish identity, account validity or sensitivity.

## What runs where

```mermaid
flowchart TD
    C[Text client] --> A[FastAPI authentication and limits]
    A --> S[Validate and screen all client roles]
    S -->|Blocked| B[403]
    S -->|Allowed| D[Request-scoped DLP tokens]
    D --> P[HTTPX provider adapter]
    P -->|Offline demo| M[Local mock echo]
    P -->|Optional live configuration| L[External model router]
    M --> R[Restore known tokens]
    L --> R
    R --> O[JSON or buffered SSE]
    B --> E[Local audit]
    P --> E
    T[Separate Telegram demo] --> F[Text and PDF or DOCX extraction]
    F --> G[Independent masking rules]
```

All client roles undergo signature screening. The gateway preserves order and reuses one token for repeated recognized values within a request. Retry routes receive the same sanitized messages. If every route fails, the gateway returns an HTTP error. Service keys separate chat access from tenant-filtered audit reads. SQLite and a local JSON log retain metadata. The optional Telegram client uses a different filtering path and does not exercise the gateway or perform inference.

## Reproduce locally

Tested with CPython 3.14.2, FastAPI, Pydantic, HTTPX, SQLite and unittest. Uvicorn serves the optional API. Telegram dependencies include pyTelegramBotAPI, pypdf and python-docx. Direct versions are pinned. Transitive dependencies are not locked. Installation needs a package source. Experiments run offline after installation. Run the commands from the root of a Git checkout in a POSIX shell. The ignore-rule test requires Git on PATH.

```sh
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
python demo_offline.py
python -m unittest discover -s tests -p 'test_phase_1[ab].py'
python test_and_benchmark.py
python evaluate_metrics.py --output reproduction.json
python stress_test.py
```

Use a new filename for each JSON output. Compare with [results.json](results.json). The archived [results.json](results.json) has SHA-256 digest `0825038d3706e08ae6f1593a2559c2fb60f216b485a4c15c47c7494503c24a97`. Timing varies. Despite its historical filename, stress_test.py measures sequential core latency only. The two smoke checks in test_and_benchmark.py are separate from the 32 gateway regression tests.

**Offline demo:** no API credentials, server or .env required. Run the script as a separate process. It creates a temporary working directory and synthetic configuration before importing the gateway. HTTPX ASGITransport sends a local POST to /v1/chat/completions. MockTransport captures the actual provider JSON and returns a deterministic token echo. No model inference occurs. The script verifies restoration, a blocked signature, rejected unauthenticated access, audit permissions and a simulated outage. The final line reports 401, 403, 403/200 and 503 respectively.

Example request used by the demo, with invented data:

```json
{"model":"auto","stream":false,"messages":[
  {"role":"system","content":"demo@example.invalid"},
  {"role":"assistant","content":"010101500003"},
  {"role":"user","content":"demo@example.invalid"}
]}
```

### Verify a reproduction

A second run in a fresh CPython 3.14.2 virtual environment installed the pinned requirements entirely from cached wheels. All 32 regression tests, both smoke checks and the mock demo passed. To repeat the installation offline with a local directory of compatible wheels, replace the install command above with `python -m pip install --no-index --only-binary=:all: --find-links /path/to/wheels -r requirements.txt`. Wheels are not included.

After producing reproduction.json, compare every category, both detectors and the screening counts with the saved file. Report environment differences separately. Do not use matching timings as a pass criterion.

```sh
python - <<'PYTHON'
import json
from pathlib import Path
saved, rerun = [json.loads(Path(name).read_text(encoding="utf-8"))
                for name in ("results.json", "reproduction.json")]
for key in ("python", "system", "architecture", "logical_cpus"):
    print(key, saved.pop(key), rerun.pop(key))
for result in (saved, rerun):
    print("Core timing (microseconds)", result["latency"].pop("core_microseconds"))
if saved != rerun:
    raise SystemExit("Evaluation data or metrics differ")
print("Metrics and evaluation settings match")
PYTHON
```

## API configuration

The optional live gateway reads its settings from process variables documented in [.env.example](.env.example). The offline demo and evaluation require no real credentials. The gateway does not load dotenv. Supply a provider key, an independent HMAC secret and three distinct role secrets through a secret manager. HMAC and client secrets require at least 32 printable non-space ASCII characters. The Telegram token belongs to a separate process. Never use demo credentials for deployment. Launching `uvicorn api:app` initializes local storage. Chat requests in that configuration can reach external providers. Use synthetic inputs only.

Send a Bearer token in the Authorization header to `POST /v1/chat/completions`. Requests require `application/json` and a nonempty messages array. Each message contains only a role (system, user or assistant) and nonblank text content. The prefix `CONFIDENTIAL_` is reserved anywhere in client text. The optional stream flag must be a JSON boolean. Model aliases are auto, gemini, gemma, llama-3 and gpt-4o. Aliases are routing preferences, not guarantees of provider identity. Tools and multimodal input are unsupported. Defaults are 262144 body bytes, 64 messages and 32768 total content characters. Operator and HR keys can request chat completions. The auditor key can read GET /v1/security/audit with limit 1–100. Prompt storage is off by default. Metadata persists.

## Preliminary experiment

[evaluation_data.py](evaluation_data.py) declares gold spans independently of detector output. Its 28 hand-authored templates include formatted variants, repeated values, mixed categories and numeric distractors. Three short RU/KK/EN prefixes yield 84 rows and 72 labelled occurrences. These rows reuse the same examples. Labels describe intended synthetic fields, including illustrative IBAN shapes, and were not externally adjudicated. Seed 20261215 controls row order only.

[evaluate_metrics.py](evaluate_metrics.py) reconstructs each occurrence from the masked text and mapping, checks the round trip and compares exact (row, type, start, end) tuples. An incorrect boundary counts as one FP and one FN. Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN). The regex baseline scans the same rows with the same candidate patterns and a fifth-digit ID split, without checksum or date filtering. The baseline permits overlaps across categories. This compares two pipelines and does not isolate the causal effect of a single check.

| Detector or category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Engine micro | 54 | 9 | 18 | .857 | .750 | .800 |
| Regex micro | 54 | 27 | 18 | .667 | .750 | .706 |
| IIN | 9 | 3 | 3 | .750 | .750 | .750 |
| BIN | 6 | 0 | 3 | 1.000 | .667 | .800 |
| Card | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IBAN | 6 | 3 | 6 | .667 | .500 | .571 |
| Email | 12 | 3 | 3 | .800 | .800 | .800 |
| Phone | 9 | 0 | 3 | 1.000 | .750 | .857 |

The category rows describe the engine. Both pipelines have per-category results in the JSON file. The engine produced 18 fewer false positives with unchanged recall on these fixtures. IBAN formatting and trailing punctuation in email text illustrate why exact spans matter. The signature screen blocked 2 of 12 separately labelled benign prompts (16.7%). This does not measure attack recall.

Recorded on Darwin arm64, 10 logical CPUs, Python 3.14.2. After 200 warm-up calls, 3000 sequential calls cycled through the shuffled texts. Nearest-rank P50/P95/P99 measured by perf_counter_ns were **6.083 / 8.750 / 14.250 microseconds** for sanitize_prompt alone. The timer excludes HTTP, authentication, audit, provider latency and restoration. No throughput or service SLA was measured.

## Limits and next research questions

This small correlated synthetic sample cannot establish statistical significance, population accuracy or multilingual robustness. Signature checks can miss indirect or distributed instructions. Client-supplied system roles retain model-facing semantics. Unrecognized content may reach a provider. Authorized chat responses restore known tokens without a separate disclosure policy. SSE chunks a completed response. API-key identity is service-level. The prototype provides no production-readiness, zero-retention or regulatory compliance guarantees.

Next experiments should use independent held-out document families, double annotation, more realistic negative examples, normalization ablations and separate end-to-end latency measurements.
