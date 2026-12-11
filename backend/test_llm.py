"""Opt-in live Gemini smoke test. Importing this module never calls the network."""

from backend.llm_client import LLMClient


def main() -> None:
    """Run the optional live Gemini smoke test."""
    response = LLMClient().generate("Explain what a multi-agent AI system is in two sentences.")
    print("Gemini smoke test succeeded; response received.")
    print(response)


if __name__ == "__main__":
    main()
