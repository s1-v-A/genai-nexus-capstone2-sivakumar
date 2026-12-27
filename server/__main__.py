"""Run the Veldra MCP server over stdio with ``python -m server``."""

from .mcp_server import mcp


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
