"""Named Cypher query templates used by the agent and ingestors."""

from typing import LiteralString


QUERY_TEMPLATES: dict[str, LiteralString] = {
    "technique_detail": "MATCH (n:Technique {id: $id}) RETURN n",
    "mitigations_for_technique": """
        MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique {id: $id})
        WHERE $owner = 'ANY' OR m.owner = $owner
        RETURN m.id AS id, m.name AS name, m.description AS description, m.owner AS owner
    """,
    "techniques_by_tactic": """
        MATCH (t:Technique)-[:ACHIEVES]->(tac:Tactic)
        WHERE tac.name = $tactic OR tac.id = $tactic
        RETURN t.id AS id, t.name AS name, t.description AS description
    """,
    "case_studies_for_technique": """
        MATCH (t:Technique {id: $id})-[:DEMONSTRATED_BY]->(cs:CaseStudy)
        RETURN cs.id AS id, cs.name AS name, cs.description AS description, cs.date AS incident_date
    """,
    "hybrid_search": """
        CALL db.index.vector.queryNodes('technique_embedding', 5, $query_vec)
        YIELD node AS t, score AS semantic_score
        MATCH (t)-[:ACHIEVES]->(tac:Tactic)
        OPTIONAL MATCH (m:Mitigation)-[:MITIGATES]->(t)
        RETURN t.id AS id, t.name AS name, tac.name AS tactic,
               collect(DISTINCT m.name) AS mitigations,
               semantic_score
        ORDER BY semantic_score DESC
    """,
    "owasp_vuln": """
        MATCH (n:OWASPVuln {id: $id})
        OPTIONAL MATCH (n)-[:MAPS_TO]->(t:Technique)
        OPTIONAL MATCH (n)-[:REFERENCES]->(r:ExternalRef)
        OPTIONAL MATCH (n)-[:HAS_CONTROL]->(c:OWASPControl)
        RETURN n.id AS id, n.name AS name, n.description AS description,
               collect(DISTINCT {id: t.id, name: t.name}) AS mapped_techniques,
               collect(DISTINCT {id: r.id, source: r.source}) AS external_refs,
               collect(DISTINCT {text: c.text, owner: c.owner, type: c.control_type}) AS controls
    """,
}
