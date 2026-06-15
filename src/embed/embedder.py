"""Embed graph contexts and store vectors on Neo4j nodes."""

from __future__ import annotations

from collections.abc import Iterable

from src.embed.context_builder import GraphContextBuilder


def embed_nodes(labels: Iterable[str], driver: object | None = None) -> None:
    """Scaffold entrypoint for the future embedding loop."""

    _ = GraphContextBuilder(driver)
    for label in labels:
        print(f"Embedding scaffold placeholder for {label}")