"""Dedicated Gemini embedding client for consistent use across ingestion and retrieval."""

import os
from google import genai
from google.genai import types


def get_embedding(text: str, task_type: str = "RETRIEVAL_QUERY") -> list[float]:
    """Call gemini-embedding-2 via the official google-genai client.

    Default dimensions: 768
    """
    api_key = os.getenv("GOOGLE_API_KEY")
    if not api_key:
        raise ValueError("GOOGLE_API_KEY environment variable is not set.")

    client = genai.Client(api_key=api_key)
    
    # Map task types if needed, though gemini-embedding-004 expects specific ones
    # RETRIEVAL_QUERY for agent tools, RETRIEVAL_DOCUMENT for ingestion.
    result = client.models.embed_content(
        model="gemini-embedding-2",
        contents=[text],
        config=types.EmbedContentConfig(
            task_type=task_type,
            output_dimensionality=768
        )
    )
    if not result.embeddings or not result.embeddings[0].values:
        raise ValueError("No embeddings returned from the API.")

    return result.embeddings[0].values
