"""Run the graph-context embedding pass over already-ingested nodes."""

from __future__ import annotations

import os
import sys
import logging
from pathlib import Path
from neo4j import GraphDatabase

project_root = str(Path(__file__).parent.parent)
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.embed.embedder import embed_nodes

def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    
    uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    auth = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "your_password"))

    logging.info("Connecting to Neo4j...")
    with GraphDatabase.driver(uri, auth=auth) as driver:
        driver.verify_connectivity()
        
        logging.info("Starting embedding loop...")
        embed_nodes(["Technique", "SubTechnique", "Mitigation", "OWASPVuln"], driver)
        logging.info("Done.")

if __name__ == "__main__":
    main()