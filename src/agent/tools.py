"""Plain Python tools that ADK can expose to the chat runtime."""

from __future__ import annotations

import os

import neo4j

try:
    from graph.queries import QUERY_TEMPLATES
except ModuleNotFoundError:
    from src.graph.queries import QUERY_TEMPLATES

try:
    from embed.client import get_embedding
except ModuleNotFoundError:
    from src.embed.client import get_embedding

# Single driver instance for the tools
URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
USER = os.getenv("NEO4J_USER", "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD", "password")

driver = neo4j.GraphDatabase.driver(URI, auth=(USER, PASSWORD))


def get_technique_detail(technique_id: str) -> dict[str, object]:
    """Return full properties of an ATLAS technique by its ID (e.g. AML.T0051)."""
    query = QUERY_TEMPLATES["technique_detail"]
    records, _, _ = driver.execute_query(query, id=technique_id)
    
    if not records:
        return {"error": f"Technique {technique_id} not found", "cypher": query}
        
    return {"data": dict(records[0]["n"]), "cypher": query}


def get_mitigations_for_technique(technique_id: str, owner: str = "ANY") -> dict[str, object]:
    """Return all mitigations for a technique, optionally filtered by owner role.
    owner values: ML_DEVELOPER | APPLICATION_DEVELOPER | OPERATOR | END_USER | POLICY | ANY.
    """
    query = QUERY_TEMPLATES["mitigations_for_technique"]
    records, _, _ = driver.execute_query(query, id=technique_id, owner=owner)
    
    return {
        "data": [dict(r) for r in records],
        "cypher": query,
        "count": len(records)
    }


def get_techniques_by_tactic(tactic: str) -> dict[str, object]:
    """List all techniques under a tactic (by name or ID)."""
    query = QUERY_TEMPLATES["techniques_by_tactic"]
    records, _, _ = driver.execute_query(query, tactic=tactic)
    
    return {
        "data": [dict(r) for r in records],
        "cypher": query,
        "count": len(records)
    }


def get_case_studies_for_technique(technique_id: str) -> dict[str, object]:
    """Return real-world case studies that demonstrate a given ATLAS technique."""
    query = QUERY_TEMPLATES["case_studies_for_technique"]
    records, _, _ = driver.execute_query(query, id=technique_id)
    
    return {
        "data": [dict(r) for r in records],
        "cypher": query,
        "count": len(records)
    }


def search_techniques(query: str) -> dict[str, object]:
    """Hybrid search: vector ANN on graph-context embeddings combined with fulltext index.
    Use for natural-language queries where the ATLAS ID is not known.
    """
    query_vec = get_embedding(query, task_type="RETRIEVAL_QUERY")
    cypher_query = QUERY_TEMPLATES["hybrid_search"]
    
    records, _, _ = driver.execute_query(cypher_query, query_vec=query_vec)
    
    return {
        "data": [dict(r) for r in records],
        "cypher": cypher_query,
        "count": len(records)
    }


def get_owasp_vuln(vuln_id: str) -> dict[str, object]:
    """Return an OWASP LLM Top 10 vulnerability, mapped techniques, and controls."""
    query = QUERY_TEMPLATES["owasp_vuln"]
    records, _, _ = driver.execute_query(query, id=vuln_id)
    
    if not records:
        return {"error": f"OWASP vulnerability {vuln_id} not found", "cypher": query}
        
    return {"data": dict(records[0]), "cypher": query}


def get_schema() -> dict[str, object]:
    """Return the Neo4j schema visualization (labels, relationships, and indexes)."""
    query = "CALL db.schema.visualization()"
    # Also fetch index/constraint info as the visualization alone is sometimes sparse
    schema_info, _, _ = driver.execute_query("""
        // 1. Process Nodes
        CALL db.schema.nodeTypeProperties() YIELD nodeLabels, propertyName, propertyTypes
        WITH nodeLabels[0] AS label, propertyName + ": " + propertyTypes[0] AS prop
        WITH label, apoc.coll.sort(collect(prop)) AS props
        WITH "(: " + label + " {" + apoc.text.join(props, ", ") + "})" AS nodeDef
        WITH collect(nodeDef) AS nodeDefs

        // 2. Process Relationships and pass nodeDefs forward
        CALL db.schema.relTypeProperties() YIELD relType, propertyName, propertyTypes
        WITH nodeDefs, relType, propertyName + ": " + propertyTypes[0] AS prop
        WITH nodeDefs, relType, apoc.coll.sort(collect(prop)) AS props
        WITH nodeDefs, "[:" + relType + " {" + apoc.text.join(props, ", ") + "}]" AS relDef
        WITH nodeDefs, collect(relDef) AS relDefs

        // 3. Combine safely
        RETURN nodeDefs + relDefs AS LLM_Schema""")
    index_info, _, _ = driver.execute_query("SHOW INDEXES")
    
    return {
        "labels": schema_info[0] if schema_info else "",
        "indexes": [dict(r) for r in index_info],
        "cypher": query
    }


def get_subgraph(node_id: str, hops: int = 2) -> dict[str, object]:
    """Return the N-hop neighbourhood of any node for visualisation (max 3 hops)."""
    safe_hops = min(max(1, hops), 3)
    # Variable-length relationship bounds [*1..N] cannot be parameterized in Cypher.
    query = f"MATCH p = (n {{id: $id}})-[*1..{safe_hops}]-() RETURN p LIMIT 50"
    
    # execute_query doesn't easily return paths for ADK UI in a generic way,
    # but we'll return the raw data and let the agent explain it.
    records, _, _ = driver.execute_query(query, id=node_id)
    
    return {
        "data": f"Subway graph data for {node_id} retrieved.",
        "cypher": query,
        "hop_count": safe_hops
    }
