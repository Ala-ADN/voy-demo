"""Voy's labels are namespaced to leave legacy databases untouched."""

from src.config import DIMENSIONS

LABELS = {
    "Matrix",
    "Tactic",
    "Technique",
    "Mitigation",
    "CaseStudy",
    "ExternalRef",
    "OWASPVuln",
    "Reference",
    "OWASPControl",
}
KINDS = {
    "SPECIALIZES",
    "SEQUENCES",
    "MITIGATES",
    "ACHIEVES",
    "DEMONSTRATED_BY",
    "REFERENCES",
    "CITES",
    "SUGGESTS",
    "HAS_CONTROL",
}

SCHEMA_QUERIES = [
    "CREATE CONSTRAINT voy_entity IF NOT EXISTS FOR (n:VoyEntity) REQUIRE (n.snapshot,n.id) IS UNIQUE",
    "CREATE CONSTRAINT voy_state IF NOT EXISTS FOR (n:VoyState) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT voy_snapshot IF NOT EXISTS FOR (n:VoySnapshot) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT voy_review IF NOT EXISTS FOR (n:VoyReview) REQUIRE n.id IS UNIQUE",
    "CREATE INDEX voy_live IF NOT EXISTS FOR (n:VoyLive) ON (n.id)",
    "CREATE FULLTEXT INDEX voy_text IF NOT EXISTS FOR (n:VoySearch) ON EACH [n.name,n.description]",
    f"""CREATE VECTOR INDEX voy_vectors IF NOT EXISTS FOR (n:VoySearch) ON (n.embedding)
    OPTIONS {{indexConfig: {{`vector.dimensions`: {DIMENSIONS}, `vector.similarity_function`: 'cosine'}}}}""",
]


def apply_schema(driver):
    for query in SCHEMA_QUERIES:
        driver.execute_query(query)
    driver.execute_query("CALL db.awaitIndexes(120)")
    driver.execute_query("MERGE (:VoyState {id:'voy'})")
    indexes, _, _ = driver.execute_query("""SHOW INDEXES YIELD name,state,options
        WHERE name IN ['voy_text','voy_vectors'] RETURN name,state,options""")
    found = {row["name"]: row for row in indexes}
    if len(found) != 2 or any(row["state"] != "ONLINE" for row in indexes):
        raise ValueError("Voy search indexes are unavailable")
    config = found["voy_vectors"]["options"]["indexConfig"]
    if (
        config.get("vector.dimensions") != DIMENSIONS
        or config.get("vector.similarity_function", "").lower() != "cosine"
    ):
        raise ValueError("Incompatible voy_vectors index. Rebuild before importing.")
