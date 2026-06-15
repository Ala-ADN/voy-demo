"""Build natural-language graph context strings for embedding."""

from __future__ import annotations


class GraphContextBuilder:
    """Scaffold for serializing a node's local graph neighbourhood."""

    def __init__(self, driver: object | None = None) -> None:
        self.driver = driver

    def build(self, node_id: str, label: str) -> str:
        return f"{label} node {node_id}"