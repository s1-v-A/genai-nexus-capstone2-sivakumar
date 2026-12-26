#!/usr/bin/env python3
"""Run task conversations through the incident-response Agent."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from agent.agent import respond


DIVIDER = "=" * 60
SUBDIVIDER = "-" * 60

REDACTIONS = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED]"),
    (
        re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*)[^\s,;]+"),
        r"\1[REDACTED]",
    ),
)


def redact_secrets(value: str) -> str:
    for pattern, replacement in REDACTIONS:
        value = pattern.sub(replacement, value)
    return value


def load_tasks(tasks_path: Path) -> list[dict[str, Any]]:
    with tasks_path.open(encoding="utf-8") as task_file:
        tasks = json.load(task_file)
    if not isinstance(tasks, list):
        raise ValueError("The tasks file must contain a JSON list.")

    for index, task in enumerate(tasks, start=1):
        if (
            not isinstance(task, dict)
            or not isinstance(task.get("id"), str)
            or not task["id"].strip()
            or not isinstance(task.get("messages"), list)
        ):
            raise ValueError(
                f"Task {index} must have a non-empty string id and a messages list."
            )
    return tasks


def run_tasks(tasks: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    results: list[dict[str, Any]] = []
    error_count = 0

    print(DIVIDER)
    print("VELDRA TASK RUNNER")
    print(DIVIDER)
    print(f"Tasks: {len(tasks)}")

    for task in tasks:
        task_id = task["id"].strip()
        messages = task["messages"]
        replies: list[str] = []
        message_results: list[dict[str, Any]] = []
        task_errors = 0

        print(f"\n{DIVIDER}")
        print(f"TASK {task_id}")
        print(DIVIDER)

        for index, message in enumerate(messages, start=1):
            user = message.get("user") if isinstance(message, dict) else None
            text = message.get("text") if isinstance(message, dict) else None
            error_type: str | None = None

            safe_user = redact_secrets(user) if isinstance(user, str) else user
            safe_text = redact_secrets(text) if isinstance(text, str) else text
            turn_label = f" ({index}/{len(messages)})" if len(messages) > 1 else ""
            user_label = safe_user.strip() if isinstance(safe_user, str) and safe_user.strip() else "unknown"
            print(f"\nUser{turn_label} [{user_label}]:")
            print(safe_text if isinstance(safe_text, str) else repr(safe_text), flush=True)

            if not isinstance(user, str) or not user.strip():
                reply = "Error: message user must be a non-empty employee ID."
            elif not isinstance(text, str) or not text.strip():
                reply = "Error: message text must be a non-empty string."
            else:
                try:
                    reply = respond(task_id, user, text)
                    if not isinstance(reply, str) or not reply.strip():
                        reply = "Error: Agent returned an empty or invalid response."
                except Exception as exc:
                    error_type = type(exc).__name__
                    reply = f"Error: Agent call failed ({error_type})."

            reply = redact_secrets(reply)
            is_error = reply.startswith("Error:")
            if error_type is None and is_error:
                error_type = "AgentResponseError"

            print("\nAgent:")
            print(reply)

            if is_error:
                error_count += 1
                task_errors += 1
                print(
                    f"[{task_id}] message {index}/{len(messages)}: "
                    f"ERROR ({error_type or 'AgentResponseError'})",
                    file=sys.stderr,
                )

            replies.append(reply)
            message_results.append(
                {
                    "message_index": index,
                    "user": safe_user,
                    "input": safe_text,
                    "reply": reply,
                    "status": "error" if is_error else "ok",
                    **({"error_type": error_type} if error_type else {}),
                }
            )

        print(f"\n{SUBDIVIDER}")
        if task_errors:
            print(f"Task {task_id} finished with {task_errors} error(s)")
        else:
            print("Task completed")
        print(SUBDIVIDER)

        results.append(
            {
                "id": task_id,
                "replies": replies,
                "message_results": message_results,
            }
        )

    return results, error_count


def main() -> int:
    repo_root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Run task messages through the Veldra incident-response Agent."
    )
    parser.add_argument(
        "tasks",
        nargs="?",
        type=Path,
        default=repo_root / "data" / "tasks" / "sample_tasks.json",
        help="JSON task list (default: data/tasks/sample_tasks.json)",
    )
    parser.add_argument(
        "results",
        nargs="?",
        type=Path,
        default=repo_root / "eval" / "results.json",
        help="JSON output path (default: eval/results.json)",
    )
    args = parser.parse_args()

    tasks = load_tasks(args.tasks)
    results, error_count = run_tasks(tasks)

    args.results.parent.mkdir(parents=True, exist_ok=True)
    with args.results.open("w", encoding="utf-8") as results_file:
        json.dump(results, results_file, indent=2, ensure_ascii=False)
        results_file.write("\n")

    total_replies = sum(len(task["replies"]) for task in results)
    print(f"\n{DIVIDER}")
    print("RUN SUMMARY")
    print(DIVIDER)
    print(f"Tasks   : {len(results)}")
    print(f"Messages: {total_replies}")
    print(f"Errors  : {error_count}")
    print(f"Results : {args.results}")
    return 0 if error_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())