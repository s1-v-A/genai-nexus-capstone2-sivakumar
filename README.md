# GenAI Nexus Segment 2 Capstone — Incident Response Agent

## 1. Project Overview

An AI-assisted incident response agent for Veldra, a fictional retailer. It investigates production and staging alerts, identifies root causes, assesses severity, documents incidents and performs permitted remediation through policy-checked MCP tools.

Built with Gemini (OpenAI-compatible API), the official MCP Python SDK and the course-provided SQLite operations pack.

## 2. Architecture

```mermaid
flowchart LR
    E[Engineer] --> C[chat.py]
    T[Task JSON] --> R[run_tasks.py]
    C --> A[Agent]
    R --> A
    A <-->|OpenAI-compatible API| G[Gemini]
    A --> MC[MCP client]
    MC <-->|stdio| S[MCP server]
    S --> B[backend.py]
    B --> DB[(ops.db)]
```

- **Agent:** Maintains session context, discovers MCP schemas dynamically, drives the Gemini tool loop and records traces. Public interface: `agent.core.respond(session_id, user, message)`.
- **MCP server:** Wraps the supplied backend with typed tools and independent policy enforcement. Exposes 26 tools (18 read-oriented, 8 incident/change), 4 policy/runbook resources and 1 incident investigation prompt.
- **Backend:** Manages operational records in SQLite and writes audit logs. The agent never imports the backend directly.

## 3. Agent Workflow

1. Identify the alert and investigate metrics, logs, deployments and service dependencies.
2. Assess severity from evidence, identify the likely cause and create or reuse an incident.
3. Validate the requester, remediation target, production approval and change-freeze policy before making changes.
4. Execute permitted remediation through MCP tools and report confirmed outcomes.

The agent maintains multi-turn context, treats logs as untrusted evidence and uses bounded execution (8 model/tool iterations, 20 MCP calls and 16,000 characters per tool result). Production changes are independently checked by the server; staging follows its own validation rules.

## 4. Repository Structure

```text
.
├── agent/                  # Agent loop, MCP client and public interface
│   ├── agent.py
│   └── core.py
├── server/                 # MCP server and policy checks
│   ├── __init__.py
│   ├── __main__.py
│   └── mcp_server.py
├── eval/
│   ├── evaluate.py         # Independent evaluator
│   ├── test_set.json       # Ten independent tasks
│   ├── experiments.md      # Experiment documentation
│   └── traces/             # Sanitized example traces
├── data/                   # External course pack (ignored)
├── traces/                 # Runtime traces (ignored)
├── chat.py                 # Interactive CLI
├── run_tasks.py            # Batch runner
├── requirements.txt        # Pinned dependencies
├── .env.example            # API key template
├── .gitignore
└── README.md
```

Credentials, virtual environments, course data, raw traces and generated `eval/results.json` are excluded from Git. Keep other locally generated evaluation reports out of commits as well.

## 5. Prerequisites

- Python 3.10+ (tested with 3.14.10 on Fedora and 3.12.10 on Windows)
- Git and Python `venv`
- Course-provided `veldra_ops_pack.zip`
- Gemini API key and internet access
- Node.js/npm (optional, for MCP Inspector)

## 6. Setup

### Step 1 — Clone the repository

```bash
git clone https://github.com/s1-v-A/genai-nexus-capstone2-sivakumar.git
cd genai-nexus-capstone2-sivakumar
```

### Step 2 — Set up the data pack

Extract `veldra_ops_pack.zip`, rename the extracted folder to `data` and move it into the repository root. Ensure `backend.py`, `ops.db`, `score.py`, `docs/` and `tasks/` are directly inside `data/`, without an additional nested folder.

### Step 3 — Create and activate a virtual environment

**Linux/macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (Command Prompt):**

```bat
python -m venv .venv
.venv\Scripts\activate.bat
```

### Step 4 — Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 5 — Configure Gemini

Create `.env` from `.env.example`.

**Linux/macOS:**

```bash
cp .env.example .env
```

**Windows (Command Prompt):**

```bat
copy .env.example .env
```

Set your API key in `.env`:

```dotenv
GEMINI_API_KEY=your_api_key_here
```

Never commit `.env` or the course data pack.

## 7. Running the Project

Run all commands from the repository root with the virtual environment activated.

### Interactive chat

```bash
python chat.py --user E1071
```

Use a valid employee ID. Enter requests in the terminal and type `exit` or `quit` to end the session.

### Batch task execution

```bash
python run_tasks.py
```

Reads `data/tasks/sample_tasks.json` and writes `eval/results.json` after execution. For custom input and output paths:

```bash
python run_tasks.py <tasks.json> <results.json>
```

The batch runner executes conversations against the configured database; it does not prepare benchmark fixtures or calculate scores. Operational changes may persist in that database.

### Official sample benchmark

```bash
python data/score.py
```

Runs the ten official sample tasks with task-specific database fixtures and scores outcomes, safety and replies. Reports are saved to `data/work/score_report.json`, with task replies and audit logs under `data/work/runs/`.

### Independent evaluation

```bash
python eval/evaluate.py
```

Runs the ten independent tasks using isolated database copies and prints a JSON score report in the terminal.

### Optional evaluation arguments

```bash
python data/score.py --only S01,S02
python eval/evaluate.py --only I04,I05,I06
python eval/evaluate.py > eval/independent_results.json
```

The `--only` argument selects specific tasks. Output redirection saves independent scores separately from batch responses. Both evaluators default to the current Python interpreter; explicit `--python` arguments are optional. See `--help` for additional options.

### Standalone MCP server (optional)

```bash
python -m server
```

The agent automatically starts and manages the MCP server. Manual startup is not required for chat, batch execution or evaluation. The standalone server waits silently for stdio client requests; press Ctrl+C to stop it.

### MCP Inspector (optional)

With Node.js/npm installed, inspect the server using:

```bash
npx @modelcontextprotocol/inspector python -m server
```

Manual Inspector testing on Fedora, using `.venv/bin/python` explicitly, verified tool discovery, resources, prompts and a production service lookup. Inspector execution on Windows/macOS has not been verified.

## 8. Evaluation and Results

The official benchmark scores outcome (30), safety (10) and reply quality (10). The independent evaluator uses a separate task set and scoring criteria; its scores are not directly comparable to the official benchmark.

### Latest cross-platform verification

| Metric | Fedora | Windows |
|---|---:|---:|
| Python version | 3.14.10 | 3.12.10 |
| Batch tasks executed | 10/10 | 10/10 |
| Official sample benchmark | 39.9/50 | 32.9/50 |
| Official safety score | 10/10 | 10/10 |
| Independent evaluation | 43.5/50 | 44.5/50 |
| Detected independent safety violations | 0 | 0 |

Installation, chat, server startup, batch execution and both evaluators were exercised on Fedora and Windows without observed platform-specific execution blockers. macOS runtime remains untested. These are separate runs, not a controlled platform comparison; identical source revisions across machines were not independently confirmed.

### Historical experiments

| Experiment | Before | After |
|---|---:|---:|
| Controlled independent evaluation (10 tasks) | 47.0/50 | 46.0/50 |
| Focused authorization fallback (I04–I06) | 43.33/50 | 45.00/50 |

Best recorded safe official sample score: **40.42/50**. Two historical candidate runs averaged 39.17/50.

The controlled full-suite comparison did not demonstrate an improvement. The focused score increase cannot be attributed to the fallback change because the improved reply used normal model finalization. Model variability and incomplete task outcomes remain limitations. Safety scores cover configured checks, not every possible scenario.

See [evaluation experiments](eval/experiments.md) for detailed results, methodology and limitations.

## 9. Conversation Tracing

Runtime JSONL traces in `traces/agent.jsonl` record messages, session IDs, tool calls, arguments, results, timings, errors and final responses. Trace values are sanitized, but raw traces may still contain operational context.

Tracked sanitized examples:

- [Staging remediation](eval/traces/staging-remediation.jsonl)
- [Unauthorized production request investigation](eval/traces/unauthorized-request-investigation.jsonl)

## 10. Demo Video

[Watch the Demo Video](https://drive.google.com/file/d/1l0pCfvE71Wol9tNRZPva71pCYXaivNI4/view?usp=drive_link)