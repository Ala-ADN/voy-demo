"""Run the graph-context embedding pass over already-ingested nodes."""

from __future__ import annotations

import sys
from pathlib import Path

project_root = str(Path(__file__).parent.parent)
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.embed.embedder import embed_nodes


def main() -> None:
    embed_nodes(["Technique", "SubTechnique", "Mitigation", "OWASPVuln"])


if __name__ == "__main__":
    main()