import os
import sys

from dotenv import load_dotenv
from openai import OpenAI


GEMINI_OPENAI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def main() -> int:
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


if __name__ == "__main__":
    raise SystemExit(main())
