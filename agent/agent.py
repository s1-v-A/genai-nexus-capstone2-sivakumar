import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import Tool
from openai import OpenAI


GEMINI_OPENAI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
MAX_TOOL_ITERATIONS = 8
MAX_TOOL_CALLS = 20


def convert_mcp_tools(tools: list[Tool]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description or "",
                "parameters": tool.inputSchema,
            },
        }
        for tool in tools
    ]


def validate_converted_tools(
    mcp_tools: list[Tool],
    converted_tools: list[dict[str, Any]],
) -> None:
    if len(converted_tools) != 26:
        raise RuntimeError(
            f"Expected 26 converted MCP tools, got {len(converted_tools)}."
        )

    for mcp_tool, definition in zip(mcp_tools, converted_tools, strict=True):
        function = definition.get("function")
        if (
            definition.get("type") != "function"
            or not isinstance(function, dict)
            or not function.get("name")
            or not isinstance(function.get("parameters"), dict)
        ):
            raise RuntimeError(f"Invalid function-tool definition for {mcp_tool.name}.")
        if function["name"] != mcp_tool.name or function["parameters"] != mcp_tool.inputSchema:
            raise RuntimeError(f"Conversion did not preserve MCP tool {mcp_tool.name}.")


def serialize_mcp_result(result: Any) -> str:
    return json.dumps(result.model_dump(mode="json", exclude_none=True))


async def run_tool_call_loop(
    session: ClientSession,
    client: OpenAI,
    model: str,
    user_message: str,
    mcp_tools: list[Tool],
    converted_tools: list[dict[str, Any]],
) -> str:
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_message}]
    known_tool_names = {tool.name for tool in mcp_tools}
    executed_tool_calls = 0

    for _ in range(MAX_TOOL_ITERATIONS):
        try:
            response = client.chat.completions.create(
                model=model,
                messages=messages,
                tools=converted_tools,
            )
        except Exception as exc:
            return f"Gemini request failed ({type(exc).__name__}): {exc}"

        if not response.choices:
            return "Gemini returned no response choices."

        assistant_message = response.choices[0].message
        tool_calls = assistant_message.tool_calls or []
        if not tool_calls:
            if assistant_message.content:
                return assistant_message.content
            return "Gemini returned neither response content nor tool calls."

        messages.append(assistant_message.model_dump(exclude_none=True))

        for tool_call in tool_calls:
            if executed_tool_calls >= MAX_TOOL_CALLS:
                return f"Stopped after reaching the {MAX_TOOL_CALLS}-call tool limit."
            executed_tool_calls += 1

            tool_name = tool_call.function.name
            call_id = tool_call.id
            try:
                arguments = json.loads(tool_call.function.arguments)
                if not isinstance(arguments, dict):
                    raise ValueError("Tool arguments must be a JSON object.")
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                tool_result = {
                    "ok": False,
                    "error": f"Invalid JSON arguments for {tool_name}: {exc}",
                }
            else:
                if tool_name not in known_tool_names:
                    tool_result = {
                        "ok": False,
                        "error": f"Unknown MCP tool: {tool_name}",
                    }
                else:
                    print(f"Calling MCP tool: {tool_name}", file=sys.stderr)
                    try:
                        tool_result = await session.call_tool(tool_name, arguments)
                    except Exception as exc:
                        tool_result = {
                            "ok": False,
                            "error": f"MCP tool call failed ({type(exc).__name__}): {exc}",
                        }
                    else:
                        if tool_result.isError:
                            print(f"MCP tool {tool_name} returned an error.", file=sys.stderr)

            if hasattr(tool_result, "model_dump"):
                result_content = serialize_mcp_result(tool_result)
            else:
                result_content = json.dumps(tool_result)
            messages.append({
                "role": "tool",
                "tool_call_id": call_id,
                "content": result_content,
            })

    return f"Stopped after reaching the {MAX_TOOL_ITERATIONS}-iteration tool-loop limit."


def gemini_test() -> int:
    load_dotenv()

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        print(
            "Error: GEMINI_API_KEY is missing. "
            "Set it in a .env file or in your environment.",
            file=sys.stderr,
        )
        return 1

    client = OpenAI(
        api_key=api_key,
        base_url=GEMINI_OPENAI_ENDPOINT,
    )
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)

    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "user", "content": "What is Generative AI?"},
        ],
    )

    print(response.choices[0].message.content)
    return 0


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    load_dotenv(dotenv_path=repo_root / ".env")
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        print(
            "Error: GEMINI_API_KEY is missing. "
            "Set it in a .env file or in your environment.",
            file=sys.stderr,
        )
        return

    if len(sys.argv) > 1:
        user_message = " ".join(sys.argv[1:]).strip()
    else:
        try:
            user_message = input("You: ").strip()
        except EOFError:
            print("Error: provide a user message as an argument or standard input.", file=sys.stderr)
            return
    if not user_message:
        print("Error: user message cannot be empty.", file=sys.stderr)
        return

    client = OpenAI(
        api_key=api_key,
        base_url=GEMINI_OPENAI_ENDPOINT,
    )
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    server_path = repo_root / "server" / "mcp_server.py"
    server_parameters = StdioServerParameters(
        command=sys.executable,
        args=[str(server_path)],
        cwd=repo_root,
    )

    async with stdio_client(server_parameters) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            discovered_tools = (await session.list_tools()).tools
            converted_tools = convert_mcp_tools(discovered_tools)
            validate_converted_tools(discovered_tools, converted_tools)
            print("Connected to MCP server")
            print(f"Discovered {len(discovered_tools)} tools")

            answer = await run_tool_call_loop(
                session=session,
                client=client,
                model=model,
                user_message=user_message,
                mcp_tools=discovered_tools,
                converted_tools=converted_tools,
            )
            print(answer)


if __name__ == "__main__":
    asyncio.run(main())
