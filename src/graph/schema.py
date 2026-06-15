"""Cypher schema definitions for constraints and indexes."""

from typing import List, LiteralString


SCHEMA_QUERIES: List[LiteralString] = [
    # -- Uniqueness constraints
    "CREATE CONSTRAINT tactic_id IF NOT EXISTS FOR (n:Tactic) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT technique_id IF NOT EXISTS FOR (n:Technique) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT mitigation_id IF NOT EXISTS FOR (n:Mitigation) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT casestudy_id IF NOT EXISTS FOR (n:CaseStudy) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT owaspvuln_id IF NOT EXISTS FOR (n:OWASPVuln) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT externalref_id IF NOT EXISTS FOR (n:ExternalRef) REQUIRE n.id IS UNIQUE",

    # -- Full-text indexes (lexical search / exact ID fallback)
    "CREATE FULLTEXT INDEX technique_text IF NOT EXISTS FOR (n:Technique|SubTechnique) ON EACH [n.name, n.description]",
    "CREATE FULLTEXT INDEX owasp_text IF NOT EXISTS FOR (n:OWASPVuln) ON EACH [n.name, n.description]",

    # -- Vector indexes (semantic search — populated by run_embed.py)
    "CREATE VECTOR INDEX technique_embedding IF NOT EXISTS FOR (n:Technique) ON (n.embedding) OPTIONS { indexConfig: { `vector.dimensions`: 768, `vector.similarity_function`: 'cosine' }}",
    "CREATE VECTOR INDEX mitigation_embedding IF NOT EXISTS FOR (n:Mitigation) ON (n.embedding) OPTIONS { indexConfig: { `vector.dimensions`: 768, `vector.similarity_function`: 'cosine' }}",
    "CREATE VECTOR INDEX owaspvuln_embedding IF NOT EXISTS FOR (n:OWASPVuln) ON (n.embedding) OPTIONS { indexConfig: { `vector.dimensions`: 768, `vector.similarity_function`: 'cosine' }}",
]