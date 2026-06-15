"""Apply Neo4j constraints and indexes for the voy-demo graph."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from neo4j import GraphDatabase

project_root = str(Path(__file__).parent.parent)
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.graph.schema import SCHEMA_QUERIES


def main() -> None:
    uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    auth = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "your_password"))

    with GraphDatabase.driver(uri, auth=auth) as driver:
        driver.verify_connectivity()
        for query in SCHEMA_QUERIES:
            driver.execute_query(query)
    print(f"Applied {len(SCHEMA_QUERIES)} schema statements.")


if __name__ == "__main__":
    main()