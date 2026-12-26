#!/usr/bin/env python3
"""Thin interactive CLI wrapper around the Veldra incident-response agent."""
from __future__ import annotations

import argparse
import uuid

from agent.agent import respond

DIVIDER = "=" * 60


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Start an interactive session with the Veldra incident-response agent."
    )
    parser.add_argument(
        "--user",
        required=True,
        help="Employee ID of the engineer in this session (e.g. E1071).",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    user = args.user.strip()
    if not user:
        parser.error("--user must be a non-empty employee ID.")

    session_id = f"chat-{uuid.uuid4().hex[:8]}"

    print(DIVIDER)
    print("VELDRA INCIDENT RESPONSE AGENT")
    print(DIVIDER)
    print(f"User   : {user}")
    print(f"Session: {session_id}")
    print()
    print("Type your message below.")
    print("Type 'exit' or 'quit' to end the session.")

    try:
        while True:
            try:
                message = input("\nYou > ").strip()
            except EOFError:
                print("\nSession ended.")
                return 0

            if not message:
                continue
            if message.lower() in {"exit", "quit"}:
                print("\nSession ended.")
                return 0

            print("\nAgent >", flush=True)
            reply = respond(session_id, user, message)
            print(reply)
    except KeyboardInterrupt:
        print("\nSession ended.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
