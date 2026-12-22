"""Stable context built only from source facts and accepted mappings."""

from collections import defaultdict

from src.config import DIMENSIONS, EMBED_MODEL, TEMPLATE
from src.ingest.base import digest

CONTEXT_QUERY = """
MATCH (n:VoyEntity {snapshot:$snapshot}) WHERE n.label IN ['Technique','Mitigation','OWASPVuln']
OPTIONAL MATCH (n)-[r:ACHIEVES|SPECIALIZES|MITIGATES|DEMONSTRATED_BY|HAS_CONTROL]-(other)
WITH n, collect(DISTINCT CASE WHEN other IS NOT NULL THEN
    [type(r), other.label, other.id, coalesce(other.name,other.text), r.description, other.owner, startNode(r)=n]
    END) AS links
OPTIONAL MATCH (n)-[:CITES|SUGGESTS]-(ref:VoyReference)-[s:CITES|SUGGESTS]-(m)
WHERE (n:VoyOWASPVuln AND m:VoyTechnique OR n:VoyTechnique AND m:VoyOWASPVuln)
  AND EXISTS { MATCH (ref)-[:SUGGESTS {status:'accepted'}]->(t) WHERE t=n OR t=m }
RETURN n.id AS id,n.snapshot AS snapshot,n.label AS label,n.name AS name,
       n.description AS description,links,collect(DISTINCT m.name) AS mappings
"""


def context(item):
    sections = defaultdict(set)
    for kind, label, key, name, text, owner, outgoing in item["links"]:
        if kind == "SPECIALIZES":
            label = "Parent" if outgoing else "Child"
        sections[label].add(" ".join(filter(None, [key, name, text, owner])))
    sections["Reviewed mapping"].update(item["mappings"])
    lines = [f"{item['label']} {item['id']}: {item['name']}", item["description"]]
    for label, values in sorted(sections.items()):
        lines.extend(f"{label}: {value}" for value in sorted(values))
    return "\n".join(filter(None, lines))


def fingerprint(text):
    return digest([EMBED_MODEL, DIMENSIONS, TEMPLATE, text])
