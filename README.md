# GenAI Nexus Capstone 2 — Incident Response Agent

An AI-powered incident response agent for the Veldra production environment.

The agent helps an on-call engineer investigate production incidents, identify
possible root causes, and perform controlled operational actions through an
MCP server.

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

## Requirements

- Python 3.10+
- Gemini API key
- Terminal environment
- No notebook or UI

## Setup

Setup and installation instructions will be documented as the project is built.

## Running

The agent will be run from the terminal.

Detailed usage instructions will be added as the implementation is completed.

## Safety

The agent is designed to investigate incidents and perform production changes
only when the required authorization, incident approval, and change-freeze
rules are satisfied.

## Data

The `data/` directory contains the provided Veldra operations pack and is not
committed to the repository.
