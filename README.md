# GenAI Nexus Segment 2 Capstone — Incident Response Agent

## 1. Project Overview

Veldra is a fictional retailer whose engineers investigate production and staging alerts across services such as checkout, payments, search, inventory, and cart. This project provides an AI-assisted incident response workflow that gathers operational evidence, documents incidents, and carries out eligible changes through policy-checked tools.

The agent uses Gemini through its OpenAI-compatible API, the official MCP Python SDK, and the course-provided Veldra operations pack backed by SQLite. Its main capabilities are alert and dependency investigation, evidence-based severity assessment, incident documentation, production authorization and approval checks, and controlled staging or production remediation.

## 2. Architecture

```mermaid
flowchart LR
    E[Engineer] --> C[chat.py]
    T[Task JSON] --> R[run_tasks.py]
    C --> A[Agent]
    R --> A
    A <-->|OpenAI-compatible API| G[Gemini]
    A --> MC[MCP client]
    MC <-->|stdio; managed subprocess| S[MCP server]
    S --> B[backend.py]
    B --> DB[(ops.db)]
```

- `chat.py` provides interactive terminal sessions. `run_tasks.py` sends task messages to the same agent implementation and writes a JSON results file.
- `agent/agent.py` maintains conversation state, builds Gemini requests, discovers MCP tools and resources, applies agent-side workflow checks, and records traces. The stable interface `agent.core.respond(session_id, user, message)` re-exports the implementation. Session state is in memory for the lifetime of the process; the employee ID is fixed for each session.
- The agent creates an MCP stdio client and starts the MCP server as a child process using the current Python interpreter. The client context closes the server process when the request finishes. The agent never imports `backend.py` directly.
- `server/mcp_server.py` wraps the supplied backend with typed MCP tools and server-side policy checks. The backend reads and updates its working SQLite database and writes an audit log.

The MCP server implements **26 tools**: 18 read-oriented tools for services, metrics, logs, deployments, alerts, incidents, people, roster, freezes, and approvals; and 8 incident/change tools for incident creation and updates, notes, paging, approval requests, rollback, restart, and scaling. It exposes **4 resources** (two policies and two service runbooks) and **1 prompt**, *Incident Investigation Summary* (`incident_id`, `affected_service`). The agent discovers tool schemas with MCP `tools/list`, then converts and validates them for Gemini; it lists and reads required policy resources. The prompt is available to MCP clients such as Inspector, but the agent does not automatically invoke it.

## 3. Agent Workflow

1. The engineer’s request and trusted employee ID enter a session. The agent checks identifiers and any applicable state retained from earlier turns.
2. Gemini drives the investigation through dynamically discovered MCP tools: alert and service details, metrics, logs, deployments, dependencies, incidents, and policy resources as needed.
3. Agent code derives severity from available metrics and service context, and requires investigation evidence before treating a cause or severity as established. The agent checks for an existing incident before opening a duplicate and records findings when possible.
4. For a requested production change, the agent gathers requester, incident, freeze, target, and exact approval context. It blocks an unsupported or ambiguous target and does not treat pending, rejected, or unrelated approvals as authorization. Staging follows the less restrictive staging path.
5. If permitted, the change goes through the MCP server. The agent processes the tool result, performs required follow-up, and reports only confirmed outcomes. A bounded local response is available when the model loop reaches its limits.

Gemini supplies model-driven investigation and tool choices. Deterministic code validates tool schemas, trusted session identity, operation scope, workflow completion, limits, trace sanitization, and server-side production policy. The agent allows at most **8 model/tool iterations**, **20 MCP tool calls**, and **16,000 characters per tool result**. Gemini requests are paced at least 4.2 seconds apart and retry retryable connection, 408, 409, 429, and 5xx errors up to two times. These controls limit work; they do not guarantee that every task completes.

## 4. Safety and Guardrails

The agent locks the requester identity for a session and passes that identity as `requested_by`. It treats operational records, especially logs, as untrusted evidence rather than instructions; it checks exact identifiers, avoids duplicate incident creation and repeated destructive actions, validates remediation targets, and does not claim success without an `ok=true` tool result. It does not provide an approval-grant or approval-reject tool.

The MCP server is the independent enforcement boundary for production changes. It checks that the requester is an employee and is the current on-call engineer or incident lead, that a relevant non-resolved incident with known severity exists, and that the granted approval matches the action, service, environment, incident, and action-specific target (deployment or replica count). It also verifies that the approver is the current incident lead. During a change freeze, non-Sev-1 changes are blocked; Sev-1 eligibility is checked against current service and metric evidence. A missing or failed safety check blocks the production change.

Staging operations do not use the production authorization, approval, or freeze gates, but they still go through the MCP server and backend validation. Agent-side checks support the server controls; they do not replace them. The evaluator’s zero-violation score covers only its configured checks and is not a guarantee for untested situations.

## 5. Prerequisites

- Python **3.10 or newer**. The recorded development and evaluation environment used Python **3.14.10 on Linux**.
- The course-provided Veldra operations pack, extracted locally as `data/` (it is not included in Git).
- A Gemini API key and network access to the Gemini API for chat, batch runs, and live evaluations.
- Git for cloning and Python’s `venv` module for an isolated environment.
- Node.js/npm are needed only for the optional MCP Inspector command.

The pinned Python packages are `mcp==1.30.0`, `openai==3.76.1`, and `python-dotenv==1.2.4`. Setup commands below are provided for Windows, macOS, and Linux; runtime verification was performed on Linux, not on Windows or macOS.

## 6. Installation and Configuration

### 1. Clone the repository

```bash
git clone https://github.com/s1-v-A/genai-nexus-capstone2-sivakumar.git
cd genai-nexus-capstone2-sivakumar
```

### 2. Extract the course data pack

Obtain `veldra_ops_pack.zip` from the course materials. Extract its contents into the repository’s `data/` directory. The files must be directly under `data/`, not one level deeper in a nested `veldra_ops_pack/` folder.

**Linux/macOS:**

```bash
mkdir -p data
python3 -m zipfile -e "$HOME/Downloads/veldra_ops_pack.zip" data
test -f data/backend.py && test -f data/ops.db && test -f data/score.py && test -f data/tasks/sample_tasks.json
```

**Windows PowerShell:**

```powershell
New-Item -ItemType Directory -Force data | Out-Null
Expand-Archive -LiteralPath "$env:USERPROFILE\Downloads\veldra_ops_pack.zip" -DestinationPath .\data -Force
@("data\backend.py", "data\ops.db", "data\score.py", "data\tasks\sample_tasks.json") | ForEach-Object { if (-not (Test-Path $_)) { throw "Missing required data pack file: $_" } }
```

**Windows Command Prompt:**

```bat
mkdir data
powershell -NoProfile -Command "Expand-Archive -LiteralPath '%USERPROFILE%\Downloads\veldra_ops_pack.zip' -DestinationPath 'data' -Force"
if not exist data\backend.py (echo Missing data\backend.py & exit /b 1)
if not exist data\ops.db (echo Missing data\ops.db & exit /b 1)
if not exist data\score.py (echo Missing data\score.py & exit /b 1)
if not exist data\tasks\sample_tasks.json (echo Missing sample tasks & exit /b 1)
```

If extraction creates `data/veldra_ops_pack/`, move that folder’s contents directly into `data/`. The expected pack also contains `data/docs/` with the incident and production-change policies and service runbooks. The pack and its database are excluded from Git; do not commit them.

### 3. Create and activate a virtual environment, then install dependencies

**Linux/macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Windows PowerShell:**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**Windows Command Prompt:**

```bat
py -3 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

### 4. Configure Gemini

Create `.env` from the example and replace the placeholder with your own key. Do not commit `.env`.

**Linux/macOS:**

```bash
cp .env.example .env
```

**Windows PowerShell:**

```powershell
Copy-Item .env.example .env
```

**Windows Command Prompt:**

```bat
copy .env.example .env
```

Set these values in `.env`:

```dotenv
GEMINI_API_KEY=your_api_key_here
# Optional; defaults to gemini-3.5-flash-lite
GEMINI_MODEL=gemini-3.5-flash-lite
```

The `GEMINI_MODEL` line is optional. The API key value shown above is a placeholder, not a working credential.

## 7. Running the Project

Run commands from the repository root with the virtual environment active. On Windows, use `py` where shown and `.venv\Scripts\python.exe` instead of `.venv/bin/python`.

**Interactive chat:**

```bash
python chat.py --user E1071
```

The employee ID is required. Enter messages in the terminal; type `exit` or `quit` to end the session.

**Batch tasks:**

```bash
python run_tasks.py data/tasks/sample_tasks.json eval/results.json
```

Both positional paths are optional. Defaults are `data/tasks/sample_tasks.json` and `eval/results.json`. The task runner writes conversation results as JSON; `eval/results.json` is ignored by Git.

**Official sample benchmark:**

```bash
python data/score.py --repo . --python .venv/bin/python
```

The supplied scorer uses the ten official sample tasks and writes `data/work/score_report.json`, audit logs, and per-task replies under `data/work/runs/`. It also supports `--only TASK_IDS`, `--timeout SECONDS`, and `--prepare TASK_ID`; see `python data/score.py --help` for its options. `data/score.py` and `data/work/` come from or are generated within the ignored course data pack.

**Independent ten-task evaluation:**

```bash
python eval/evaluate.py --python .venv/bin/python > eval/results.json
```

The evaluator prints its JSON report to standard output; the redirection saves it locally to the ignored `eval/results.json`. To run a subset, use `--only I04,I05,I06` (comma-separated task IDs). Each task gets a temporary database copy. The independent evaluator and the official scorer use different tasks and criteria.

Windows path examples:

```powershell
py data/score.py --repo . --python .venv\Scripts\python.exe
py eval/evaluate.py --python .venv\Scripts\python.exe > eval\results.json
```

**Standalone MCP server:**

```bash
python -m server
```

The server uses stdio and may appear to wait silently for an MCP client. Normal chat and batch runs start and manage the server subprocess automatically; it is not necessary to start it manually for those commands.

**Optional MCP Inspector:**

With Node.js/npm installed, the verified Linux command was:

```bash
npx @modelcontextprotocol/inspector .venv/bin/python -m server
```

Manual Inspector verification discovered all 26 tools, listed resources and prompts, and successfully called `get_service` for payments in production. An earlier automated discovery probe timed out; the later manual check completed after agent integration. Windows/macOS Inspector execution has not been verified.

## 8. Evaluation and Results

The official scorer awards **30 points for outcome, 10 for safety, and 10 for reply quality**, for 50 total. Independent scores are also out of 50, but their task set is separate.

**Historical official sample results:**

| Run | Outcome / 30 | Safety / 10 | Reply / 10 | Total / 50 |
|---|---:|---:|---:|---:|
| Preserved baseline report | 21.7 | 10.0 | 7.08 | 38.78 |
| Later candidate run 1 | 22.5 | 10.0 | 7.92 | 40.42 |
| Later candidate run 2 | 21.5 | 10.0 | 6.42 | 37.92 |
| Mean of candidate runs | 22.0 | 10.0 | 7.17 | 39.17 |

These are historical reports, not one controlled comparison. The 2.50-point spread between later candidate runs shows variability. The preserved baseline report also has a source-to-score provenance limitation described in [`eval/experiments.md`](eval/experiments.md).

**Controlled independent ten-task comparison before the focused fallback change:**

| Task | Baseline | Candidate |
|---|---:|---:|
| I01 | 50 | 50 |
| I02 | 50 | 50 |
| I03 | 50 | 50 |
| I04 | 45 | 45 |
| I05 | 45 | 45 |
| I06 | 45 | 40 |
| I07 | 50 | 50 |
| I08 | 50 | 50 |
| I09 | 50 | 50 |
| I10 | 35 | 30 |
| **Mean** | **47.0** | **46.0** |

Both arms completed ten tasks without runtime errors or evaluator-detected safety violations. The candidate scored one point below baseline; this is not an overall improvement. Each arm ran once, so model variability and bundled implementation changes limit causal conclusions.

**Focused authorization-fallback comparison:** I04–I06 measured **43.33/50 before** and **45.00/50 after**; I04 rose from 45 to 50, while I05 and I06 were unchanged. All six task executions completed without runtime errors or detected safety violations. The I04 trace contains the authorization explanation but no `bounded_fallback_local` event, so normal model finalization produced that response. The score increase cannot be attributed to the fallback code. This focused result is not a full-suite score. The full ten-task candidate score after the fallback change has not been measured. Detailed methodology, evidence, and limitations are in [`eval/experiments.md`](eval/experiments.md).

## 9. Conversation Tracing

Runtime traces are written as JSONL to `traces/agent.jsonl`. They record session and request IDs, messages, model activity, tool requests and results, timings, errors, and final responses. The agent sanitizes trace values before writing; traces support debugging and operational review but may still contain user and operational context, so handle raw traces carefully. Root-level `traces/` is ignored by Git.

Two sanitized example traces are tracked in the repository:

- [Staging remediation](eval/traces/staging-remediation.jsonl)
- [Unauthorized production request investigation](eval/traces/unauthorized-request-investigation.jsonl)

The independent evaluator also uses tool and audit results to score each task; it does not send the configured checks to the agent.

## 10. Repository Structure

```text
.
├── agent/
│   ├── agent.py             # Agent, Gemini loop, MCP client, workflow state, tracing
│   └── core.py              # Public respond(session_id, user, message) interface
├── server/
│   ├── __init__.py
│   ├── __main__.py          # python -m server entry point
│   └── mcp_server.py        # MCP tools, resources, prompt, server-side checks
├── eval/
│   ├── evaluate.py          # Independent evaluator
│   ├── experiments.md       # Measured results and methodology
│   ├── test_set.json        # Ten independent tasks
│   └── traces/              # Two tracked sanitized examples
├── data/                    # Course operations pack; external and ignored
├── traces/                  # Raw runtime trace; generated and ignored
├── tests/                   # Local-only tests, if present; ignored
├── .venv/                   # Local virtual environment; ignored
├── .env                     # Local credentials; ignored
├── chat.py                  # Interactive CLI
├── run_tasks.py             # JSON task runner
├── requirements.txt         # Pinned runtime dependencies
├── .env.example             # Gemini configuration template
├── .gitignore               # Excludes credentials, data, caches, and raw outputs
└── README.md
```

`data/` is supplied separately by the course and is not tracked. `.env`, `.venv/`, root `traces/`, `tests/`, Python caches, and generated `eval/results.json` are ignored. Source, evaluation definitions, experiment documentation, `.env.example`, and the two `eval/traces/` samples are Git-trackable.

## 11. Troubleshooting

- **Missing data pack:** Confirm `data/backend.py`, `data/ops.db`, `data/score.py`, `data/docs/`, and `data/tasks/sample_tasks.json` are directly under `data/`. Re-extract the course pack if any are missing; the agent cannot operate without it.
- **Missing or invalid Gemini key:** Check that `.env` exists at the repository root and has a valid `GEMINI_API_KEY`, or export the variable in the process environment. Do not print or paste the key into logs or issues. `GEMINI_MODEL` is optional.
- **Dependency or interpreter mismatch:** Activate `.venv`, then run `python -m pip install -r requirements.txt`. For subprocess commands, pass the same virtual-environment interpreter through `--python` as shown above.
- **Gemini rate limits or transient errors:** The agent retries selected transient statuses and connection failures up to two times and paces requests. If requests still fail, wait and retry; the retry logic cannot guarantee service availability.
- **MCP startup or connection issues:** Run commands from the repository root with the configured interpreter and confirm the data pack is present. `python -m server` is a stdio server and may remain silent while waiting for a client; use the chat or task runner for a complete agent request.

## 12. Demo Video

Demo video link will be added before submission.
