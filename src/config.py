"""Shared settings. Importing modules never opens a database or model connection."""

import os
from pathlib import Path

from dotenv import load_dotenv
from neo4j import GraphDatabase

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")

DIMENSIONS = 768
EMBED_MODEL = os.getenv("VOY_EMBEDDING_MODEL", "gemini-embedding-2")
GEN_MODEL = os.getenv("VOY_GENERATION_MODEL", "gemini-3.1-flash-lite")
TEMPLATE = "voy-context-v1"


def connect(*, read=False):
    separate = read and (
        os.getenv("NEO4J_READ_USER") or os.getenv("NEO4J_READ_PASSWORD")
    )
    prefix = "NEO4J_READ_" if separate else "NEO4J_"
    user = os.getenv(prefix + "USER", "" if separate else "neo4j")
    password = os.getenv(prefix + "PASSWORD")
    if not user or not password:
        raise ValueError(f"Set {prefix}USER and {prefix}PASSWORD in .env")
    return GraphDatabase.driver(
        os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687"),
        auth=(user, password),
        connection_timeout=5,
        max_transaction_retry_time=10,
    )
