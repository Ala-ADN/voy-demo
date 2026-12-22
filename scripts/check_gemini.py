"""Explicit live Gemini smoke test with public samples and no graph writes."""

import os
import sys
from pathlib import Path
from time import monotonic

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.prompts import select_technique
from src.config import DIMENSIONS, EMBED_MODEL, GEN_MODEL
from src.embed.client import get_embedding
from src.ingest.unstructured._llm_extractor import extract_controls


def check_controls():
    controls = [
        {"id": "sample-1", "text": "Validate user input."},
        {"id": "sample-2", "text": "Monitor application logs for unusual activity."},
    ]
    extract_controls(controls, "Prompt injection")
    return f"{len(controls)} source IDs classified"


def check_selection():
    candidates = [
        {"id": "AML.T0051", "name": "LLM Prompt Injection"},
        {"id": "AML.T0011", "name": "User Execution"},
    ]
    os.environ["VOY_ASSISTED_SEARCH"] = "1"
    selected = select_technique("Find LLM Prompt Injection", candidates)
    if selected is None:
        raise ValueError("No validated candidate returned")
    return f"selected in-list ID {selected}"


def check_embedding(text, task):
    vector = get_embedding(text, task_type=task)
    if len(vector) != DIMENSIONS:
        raise ValueError("Unexpected vector dimensions")
    return f"{len(vector)} dimensions"


def main():
    if not os.getenv("GOOGLE_API_KEY"):
        print("Set GOOGLE_API_KEY in .env before running live checks.", file=sys.stderr)
        return 2
    checks = [
        (GEN_MODEL, "control classification", check_controls),
        (GEN_MODEL, "candidate selection", check_selection),
        (
            EMBED_MODEL,
            "query",
            lambda: check_embedding("prompt injection", "RETRIEVAL_QUERY"),
        ),
        (
            EMBED_MODEL,
            "document",
            lambda: check_embedding(
                "Validate input to an LLM application.", "RETRIEVAL_DOCUMENT"
            ),
        ),
    ]
    failed = False
    for model, label, run in checks:
        start = monotonic()
        try:
            result = run()
        except Exception as exc:
            # Raw SDK errors can include request details. Log only safe diagnostics.
            code = getattr(exc, "code", None)
            status = f" HTTP {code}" if isinstance(code, int) else ""
            result = f"FAIL {type(exc).__name__}{status}"
            failed = True
        else:
            result = f"PASS {result}"
        print(f"{model} / {label} / {result} ({monotonic() - start:.2f}s)", flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
