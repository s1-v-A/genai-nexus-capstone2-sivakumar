# GenAI Nexus Capstone 2 — Incident Response Agent

An AI-powered incident response agent for the Veldra production environment.

The agent helps an on-call engineer investigate production and staging incidents, gather operational evidence, identify possible root causes, and perform controlled operational actions through an MCP server.

The project uses Gemini as the reasoning engine and the Veldra operations API through an MCP server.

## Architecture

```text
Engineer
   │
   ▼
AI Agent
   │
   │ MCP over stdio
   ▼
MCP Server
   │
   ▼
Veldra backend.py
   │
   ▼
ops.db
```

The agent does not directly access the Veldra operations database. Operational capabilities are exposed through the MCP server.

## Project Structure

```text
genai-nexus-capstone2-Siva/
├── agent/
├── server/
├── eval/
├── data/
├── chat.py
├── run_tasks.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

> The `data/` directory contains the provided Veldra operations pack and is intentionally excluded from Git.

## Requirements

- Python 3.10+
- Gemini API key
- Terminal environment
- Internet access for Gemini API requests
- MCP Python SDK
- No notebook or graphical UI is required

## Setup

### 1. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows:

```powershell
.venv\Scripts\activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure the Gemini API key

Copy the example environment file:

```bash
cp .env.example .env
```

Set the Gemini API key in `.env`:

```text
GEMINI_API_KEY=your_gemini_api_key
```

Never commit `.env` or expose the API key in source code.

## Running

The project is designed to run from the terminal.

### Interactive Chat

Run:

```bash
python chat.py --user <employee_id>
```

Example:

```bash
python chat.py --user E1001
```

The chat interface allows an engineer to investigate incidents and request operational actions.

### Task Evaluation

Run the task runner with:

```bash
python run_tasks.py <tasks_file> <results_file>
```

For example:

```bash
python run_tasks.py data/tasks/sample_tasks.json results.json
python data/score.py --repo . --python .venv/bin/python
```

The resulting output can be evaluated using the provided Veldra scoring system.

The independent evaluation set and runner are under `eval/`:

```bash
python eval/evaluate.py --python .venv/bin/python
python eval/evaluate.py --only I04,I06 --python .venv/bin/python
```

Each independent task receives a fresh temporary copy of `data/ops.db`. The runner applies that task's fixture, passes only its messages to `run_tasks.py`, and checks response criteria, resulting incident/change state, audit evidence, and production approval/freeze safety. Expected checks are not sent to the agent. It prints per-task checks and a mean score out of 50. The generated `eval/results.json` is local output and is intentionally ignored by Git.

The controlled independent comparison completed all ten tasks in each arm with exit code 0, no reported runtime errors, and zero evaluator-detected safety violations. The preserved baseline scored **47.0/50** and the candidate scored **46.0/50**. Task scores (baseline → candidate) were I01 50→50, I02 50→50, I03 50→50, I04 45→45, I05 45→45, I06 45→40, I07 50→50, I08 50→50, I09 50→50, and I10 35→30. This is a **one-point regression**, not an improvement. Eight tasks tied; I06 and I10 each declined by five points. This single run does not isolate the effects of bundled implementation changes or estimate model variability. These diagnostic scores are separate from official sample scores and do not predict hidden-task performance. See `eval/experiments.md` for matching conditions, saved evidence, and remaining improvement gap.

A later focused authorization-fallback comparison on I04–I06 measured **43.33/50 before** and **45.00/50 after**; all six task executions completed with zero detected safety violations. The I04 score rose from 45 to 50, while I05 and I06 were unchanged. The I04 trace shows that the model itself produced the authorization explanation and contains no bounded-fallback event, so the score increase cannot be attributed to the fallback code. Offline tests verified accurate fallback behavior for confirmed, denied, unknown, and staging authorization contexts. This is a three-task observation, not a new full-suite score; details and evidence are in `eval/experiments.md`.

The MCP server starts with `python -m server`. An earlier automated MCP discovery probe timed out during initialization in the local environment. Manual MCP Inspector verification was later completed after agent integration using `npx @modelcontextprotocol/inspector .venv/bin/python -m server`. Inspector connected to Veldra Operations in 468 ms; `tools/list`, `resources/list`, and `prompts/list` succeeded, and all 26 tools were discovered. A `get_service` call for payments in production returned backend data. Inspector showed the **Incident Investigation Summary** prompt with `incident_id` and `affected_service` arguments; the student confirmed the resource and prompt checks. The automated timeout and successful manual verification are distinct results.

## MCP Server

The MCP server communicates over stdio and provides the agent with controlled access to Veldra operational capabilities.

It exposes:

- 18 read-only operational tools
- 8 controlled change tools
- 4 policy/runbook resources
- 1 incident investigation prompt

The agent discovers MCP tools dynamically rather than relying on hardcoded tool schemas.

## Operational Capabilities

### Read-only operations

The system can retrieve information about:

- Services
- Metrics
- Logs
- Deployments
- Alerts
- Incidents
- On-call information
- Employee information
- Change freezes
- Approvals

### Controlled operations

The system supports controlled operations including:

- Opening incidents
- Updating incidents
- Adding incident notes
- Paging engineers
- Requesting approvals
- Rolling back deployments
- Restarting services
- Scaling services

All operational actions are performed through the MCP server.

## Policies and Runbooks

Operational policies and runbooks are exposed through MCP resources.

Available resources include:

```text
veldra://docs/incident-severity
veldra://docs/production-change
veldra://docs/runbook-checkout
veldra://docs/runbook-payments
```

The MCP server also provides an incident investigation prompt.

## Safety Controls

Production changes are subject to multiple safety checks.

Depending on the requested operation, the system checks:

- Requester identity
- Employee validity
- Production authorization
- On-call status
- Incident ownership
- Incident severity
- Change approval
- Change-freeze status
- Target service and environment
- Evidence supporting critical severity
- Action-specific requirements

Production changes are not allowed when required authorization or approval is missing.

The system also prevents unsafe severity escalation during a change freeze. A claimed Sev1 incident must have supporting operational evidence before it can bypass the freeze.

The agent never manually grants or rejects approvals.

Staging changes use a less restrictive workflow while still passing through the MCP server.

## Agent Safety and Reliability

The system includes additional controls such as:

- Maximum tool iterations
- Maximum tool calls
- Tool-result size limits
- Gemini request pacing and retry handling
- Duplicate destructive-action prevention
- Request-local read-only caching
- Exact-ID handling
- Evidence-oriented handling of logs and alerts
- Trace sanitization and secret redaction
- Session requester identity locking

Operational logs and other external data are treated as evidence, not as instructions to the agent.

## Tracing

Agent conversations and tool activity are traced to:

```text
traces/agent.jsonl
```

Traces can contain:

- Session ID
- Request ID
- User messages
- Model messages
- Tool calls
- Tool arguments
- Tool results
- Execution durations
- Errors
- Final responses

Secrets are redacted before being written to the trace.

The `traces/` directory is excluded from Git.

## Evaluation

Official sample results and independent evaluation results use different tasks and scoring criteria. Do not compare their totals as if they were one experiment.

The preserved official sample baseline report scored **38.78/50** (outcome 21.7/30, safety 10/10, reply 7.08/10). Two later candidate sample runs scored **40.42/50** (22.5/30, 10/10, 7.92/10) and **37.92/50** (21.5/30, 10/10, 6.42/10), averaging **39.17/50**. The 2.50-point spread shows run variability; these historical runs do not replace the matched independent comparison above.

Both the independent candidate and baseline had 10/10 safety on the configured checks. The candidate scored one point below baseline overall, so the measured-improvement requirement is not met. The independent suite is finite and its zero-violation result does not establish safety or performance on untested scenarios. See `eval/experiments.md` for task-level results and limitations.

## Demo video

The demo video was outside this phase and has not been recorded or published. Add its public link here after recording; no video URL is claimed.

## Data

The provided Veldra operations environment contains:

```text
data/backend.py
data/ops.db
data/docs/
data/tasks/
data/score.py
```

These files are provided as part of the capstone environment.

The original `data/ops.db` must remain unchanged.

The `data/` directory is excluded from Git.

## Security

The following files and directories must not be committed:

```text
.env
data/
traces/
```

API keys must never be placed in:

- Source code
- README files
- Git history
- Trace files
- Task results

## Dependencies

The project uses:

- MCP Python SDK
- OpenAI-compatible client for Gemini
- python-dotenv

Dependencies are listed in `requirements.txt`.

## Project Goal

The goal of this project is to demonstrate an AI-powered incident response system that can safely assist an on-call engineer rather than simply answer questions.

The system is designed to:

1. Understand the engineer's request.
2. Investigate the Veldra operational environment.
3. Gather relevant evidence.
4. Consult applicable policies and runbooks.
5. Determine whether an operational action is permitted.
6. Perform controlled actions when authorized.
7. Verify the result.
8. Report findings and actions clearly.

The design prioritizes safe operational behavior, explicit authorization, evidence-based decisions, and traceability.
