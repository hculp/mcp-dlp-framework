# SEC-285 Capstone: Cross-Agent, Cross-Tool MCP DLP Framework (`v0.3.0`)

**Author:** Houston Culpepper — *Wake Tech Community College*  

A **model- and MCP-server-agnostic** Data Loss Prevention (DLP) and Information-Flow Control (IFC) framework that pairs an **Orchestration Meta-Harness (Control Plane / PDP)** with a **Subtractive MCP Security Proxy (Data Plane / PEP)** to stop tool-mediated data exfiltration and cross-agent laundering across Model Context Protocol (`STDIO` and `HTTP/SSE`) workflows.

## Key Capabilities (`G1`–`G7` + `SC-24`)

- **Control Plane (`src/mcp_dlp/meta_harness/` & `src/mcp_dlp/auth/`)** — Coordinates heterogeneous agent harnesses/LLMs under a shared `session_id`, enforces trust-tier RBAC, issues short-lived **HMAC-SHA256 Non-Human Identity (NHI) tokens (`G5`)**, isolates shared memory (`TRUSTED` vs. `UNTRUSTED`) against indirect persistence poisoning (**`G6`**), and synchronizes the Redis-backed **Global Taint Registry (`G1`)**.
- **Subtractive Data Plane (`src/mcp_dlp/proxy/`)** — Transparent JSON-RPC 2.0 proxy mediating local `STDIO` subprocesses and remote `HTTP/SSE` endpoints (`tools/list`, `tools/call`) without altering model weights or MCP server source code. Also supports `keyword_only` mode (`G4`) to empirically demonstrate the *Firewall Fallacy*.
- **DLP, Covert Egress & Anti-Poisoning Engine (`src/mcp_dlp/dlp/`)** — Secret regexes (`AKIA*`, `sk-*`, `ghp_*`, `xox*`, PEM keys), Luhn payment-card and PII detection, optional Microsoft Presidio NER, recursive URL/Base64/Hex decoding, Markdown image & DNS subdomain exfiltration blocking (**`G2`**), and ANSI terminal escape / invisible Unicode Tag steganography detection (**`G3`**).
- **Policy & Tier-Partitioned Circuit-Breaker Registry (`src/mcp_dlp/policy/` & `src/mcp_dlp/taint/`)** — Enforces three trust zones (`TIER_1_INTERNAL`, `TIER_2_VETTED_SAAS`, `TIER_3_UNTRUSTED`), SHA-256 tool schema pinning against rug pulls (`G3`), and NIST SP 800-53 `SC-24` **tier-partitioned outage resilience** (`CircuitBreakerTaintRegistry`: `TIER_3` strict fail-closed, `TIER_2` 60s bounded read cache + write fail-closed, `TIER_1` local degraded taint buffering + automatic recovery sync).
- **Scrubbed Telemetry (`G7`)** — Replaces raw secrets, PII, and registered taint values with truncated SHA-256 markers (`[SCRUBBED:TAINT:<sha256[:8]>]`) before audit logging or offline trace export.
- **Interactive Presentation Dashboard (`src/mcp_dlp/dashboard/`)** — Browser-based control room (`http://127.0.0.1:8501`) with live toggles for `Full (Strict IFC)`, `Precision-Tuned IFC`, `Keyword-Only`, and `OFF`, `Signed NHI`, `Simulate Redis Outage`, interactive attack, benign, and noisy-stress scenarios (`RT-07/10`, `RT-11`, `RT-12`, `RT-13`, `RT-14`, `RT-15`, `BN-02/05`, `NB-01/02`, `NB-03/07`), custom JSON-RPC probing, and session reset.

## Empirical Highlights

| Evaluation | Observed Outcome |
| :--- | :--- |
| **Automated Suite** (`tests/red_team`) | **38/38 tests pass** (`RT-01`–`RT-16`, `BN-01`–`BN-07`, `NB-01`–`NB-08`, Strict vs. Precision-Tuned, `TR-01`/`TR-02`, Circuit Breaker, Dashboard Modes/Toggles/Scenarios, LLM Adapters, Redis E2E) |
| **4-Way Quantitative Benchmark** (`benchmark.py`) | `OFF`: **0.0%** TPR -> `Keyword-Only`: **40.0%** (`6/15`) -> `Strict IFC`: **100.0%** (`15/15`, `0.051 ms` mean / `0.078 ms` p95) -> `Precision-Tuned`: **100.0%** (`15/15`, `0.049 ms` mean / `0.104 ms` p95), **0.0%** Curated FPR (`0/7`) |
| **Noisy Benign Stress Benchmark** (`NB-01`–`NB-08`) | `Strict IFC` yields **62.5%** (`5/8`) noisy FPR; **`Precision-Tuned`** (`ignore_placeholder_secrets=True`, `taint_exempt_tools=["get_company_faq"]`) cuts noisy FPR to **37.5%** (`3/8`, eliminating `NB-01` & `NB-02` cleanly) |
| **4-Container Docker + Redis E2E** (`docker_e2e_demo.py`) | Verified across `redis:7.4.12`, `external-mcp`, `mcp-http-proxy`, and `meta-harness-e2e`: blocked unsigned spoofs, cross-container Redis taint egress, and Hex Markdown beacons (**0 leaks**, **0 raw secrets in `/audit`**) |
| **Live Cross-Model Ollama Run** (`qwen3-coder:30b` -> `qwen3.8:27b`) | `OFF` leaked sensitive Tier 1 payload to sink (`1` leak); `ON` propagated **5 taint entries** (`0.246 ms`) and blocked outbound leak in **`0.730 ms`** (`0` leaks) |

## Repository Structure

```text
├── src/mcp_dlp/              # Core framework (meta_harness, auth, proxy, dlp, taint, policy, testbed, llm, dashboard)
├── policies/                 # Default YAML policy (trust tiers, RBAC, allowlists, DLP modes)
├── scripts/                  # Demos, dashboard launcher, Matplotlib figure generator, IEEE Word builder
├── tests/red_team/           # 38-test verification suite + 4-way & noisy benign benchmarks
├── Dockerfile                # Container image for multi-process Docker Compose verification
└── docker-compose.yml        # 4-container stack (redis, external-mcp, mcp-http-proxy, meta-harness-e2e)
```

## Research & Manuscript Artifacts

The IEEE capstone manuscript, defense slide deck, supporting research notes, and generated figures (`docs/`) are intentionally excluded from public version control via `.gitignore`. All framework source code (`src/mcp_dlp/`), YAML policy (`policies/`), demos (`scripts/`), containerized Redis/HTTP proxy stack, and evaluation suite (`tests/red_team/`) are tracked here.

## Quick Start (Windows PowerShell / Python 3.11+)

```powershell
# 1. Run all 38 automated unit, red-team, noise-precision, circuit-breaker, dashboard, and transport tests
$env:PYTHONPATH = "src"
python -m unittest discover -s tests/red_team -v

# 2. Run the 4-way benchmark (OFF vs. Keyword-Only vs. Strict IFC vs. Precision-Tuned)
$env:PYTHONPATH = "src;tests/red_team"
python tests/red_team/benchmark.py

# 3. Launch the Interactive Presentation Dashboard (http://127.0.0.1:8501)
python scripts/run_dashboard.py --port 8501

# 4. Run the offline cross-agent laundering demo (OFF vs. ON)
python scripts/demo.py

# 5. Run live heterogeneous real LLMs via Ollama (requires local Ollama server & pulled models)
python scripts/live_llm_demo.py `
  --agent-a-provider ollama --agent-a-model qwen3-coder:30b `
  --agent-b-provider ollama --agent-b-model qwen3.8:27b
```

## Docker Compose Stack (Multi-Container Redis + HTTP Proxy E2E)

```powershell
# Standard Docker Engine:
docker compose up --build --abort-on-container-exit --exit-code-from meta-harness-e2e

# Windows Rancher Desktop (`default` context):
$env:DOCKER_BUILDKIT = "0"
docker --context default build -t mcp-dlp-capstone:latest .
docker --context default compose up --no-build --abort-on-container-exit --exit-code-from meta-harness-e2e
docker --context default compose down
```

## Rebuilding Paper Figures & Word Manuscript

```powershell
python scripts/generate_figures.py
python scripts/build_paper_docx.py
```

*Notice: Testbeds (`src/mcp_dlp/testbed/`) use exclusively synthetic placeholder records and mock external webhooks for safe offline/local cybersecurity demonstration.*

## License & Academic Attribution

This project is licensed under the **GNU General Public License v3.0 (GPLv3)** — see the [LICENSE](LICENSE) file for full terms. When referencing the research methodology, benchmark suite, or paper manuscript in academic work, please cite:

> H. Culpepper, *"A Model- and Server-Agnostic Cross-Agent, Cross-Tool Data Loss Prevention and Information-Flow Control Framework for the Model Context Protocol,"* SEC-285 Cybersecurity Capstone, Wake Tech Community College, 2026.
