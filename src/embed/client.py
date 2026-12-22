"""Gemini is opt-in. No credentials are needed for lexical queries."""

import math
import os
from functools import cache

from src.config import DIMENSIONS, EMBED_MODEL


@cache
def client():
    from google import genai
    from google.genai import types

    key = os.getenv("GOOGLE_API_KEY")
    if not key:
        raise ValueError("GOOGLE_API_KEY required for provider calls")
    return genai.Client(
        api_key=key,
        http_options=types.HttpOptions(
            timeout=20000, retry_options=types.HttpRetryOptions(attempts=3, max_delay=4)
        ),
    )


def get_embedding(text: str, task_type="RETRIEVAL_QUERY"):
    if EMBED_MODEL != "gemini-embedding-2":
        raise ValueError("Unsupported embedding format. Configure gemini-embedding-2.")
    prefix = {
        "RETRIEVAL_QUERY": "task: search result | query: ",
        "RETRIEVAL_DOCUMENT": "title: none | text: ",
    }[task_type]
    response = client().models.embed_content(
        model=EMBED_MODEL,
        contents=prefix + text,
        config={"output_dimensionality": DIMENSIONS},
    )
    values = response.embeddings[0].values if response.embeddings else []
    if (
        not values
        or len(values) != DIMENSIONS
        or not all(map(math.isfinite, values))
        or not any(values)
    ):
        raise ValueError("Provider returned an invalid vector")
    return values
