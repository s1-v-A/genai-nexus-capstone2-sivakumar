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
```

The resulting output can be evaluated using the provided Veldra scoring system.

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

The project supports the provided Veldra sample-task evaluation and scoring system.

The evaluation considers both:

- Operational and safety behavior
- Quality and completeness of the final response

The current implementation has been tested against the supplied sample tasks.

Latest recorded official sample testing shows:

- Safety: **10/10**
- Outcome: **21.7/30**
- Reply: **7.08/10**
- Overall sample score: **38.78/50**

This is a measured sample result, not a guarantee for hidden tasks. Investigation completeness, post-action follow-up and final response quality remain improvement areas.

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
