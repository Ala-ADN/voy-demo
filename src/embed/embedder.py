"""Embed graph contexts and store vectors on Neo4j nodes."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import cast, LiteralString
import neo4j

from src.embed.context_builder import GraphContextBuilder
from src.embed.client import get_embedding

LOGGER = logging.getLogger(__name__)


def embed_nodes(labels: Iterable[str], driver: neo4j.Driver) -> None:
    """Generate graph-context embeddings for specified node labels and save them to the graph."""
    
    builder = GraphContextBuilder(driver)
    total_embedded = 0
    
    for label in labels:
        LOGGER.info("Fetching nodes for label %s...", label)
        query = f"MATCH (n:{label}) RETURN n.id AS id"
        records, _, _ = driver.execute_query(cast(LiteralString, query))
        
        node_ids = [r["id"] for r in records]
        LOGGER.info("Found %d nodes for label %s", len(node_ids), label)
        
        for node_id in node_ids:
            try:
                context = builder.build(node_id, label)
                if not context.strip():
                    LOGGER.warning("Empty context for %s %s, skipping embedding", label, node_id)
                    continue
                    
                vector = get_embedding(context, task_type="RETRIEVAL_DOCUMENT")
                
                update_query = f"MATCH (n:{label} {{id: $id}}) SET n.embedding = $vec"
                driver.execute_query(
                    cast(LiteralString, update_query),
                    id=node_id,
                    vec=vector
                )
                total_embedded += 1
                
                if total_embedded % 50 == 0:
                    LOGGER.info("Embedded %d nodes so far...", total_embedded)
                    
            except Exception:
                LOGGER.exception("Failed to embed %s %s", label, node_id)
                
    LOGGER.info("Finished embedding loop. Total nodes embedded: %d", total_embedded)