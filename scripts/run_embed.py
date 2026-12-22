"""Explicitly request embedding generation for the active snapshot."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.config import connect
from src.embed.embedder import embed_nodes

if __name__ == "__main__":
    with connect() as driver:
        print(embed_nodes(driver))
