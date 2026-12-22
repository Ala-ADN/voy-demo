"""Transform the pinned ATLAS export without a database or network dependency."""

import hashlib
import json
from pathlib import Path

import yaml
from atlas import schemas

from src.ingest.base import edge, provenance

STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def load_stix(path=None):
    if path:
        data = json.loads(Path(path).read_bytes())
    else:
        import httpx

        response = httpx.get(STIX_URL, timeout=45, follow_redirects=True)
        response.raise_for_status()
        data = response.json()
    if not data.get("objects"):
        raise ValueError("Empty ATT&CK bundle")
    result = {}
    for item in data["objects"]:
        if item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        for ref in item.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                result[ref["external_id"]] = item["name"]
    if not result:
        raise ValueError("No ATT&CK IDs in STIX")
    return (
        result,
        data.get("id", ""),
        hashlib.sha256(
            Path(path).read_bytes() if path else response.content
        ).hexdigest(),
    )


class AtlasNativeIngestor:
    def __init__(
        self, *, include_case_studies=False, include_attack=False, stix_path=None
    ):
        self.cases = include_case_studies
        self.attack = include_attack
        self.stix = stix_path

    def load_source(self, file_path):
        path = Path(file_path)
        export = schemas.AtlasExport(**yaml.safe_load(path.read_bytes()))
        self.meta = provenance(
            path.resolve(),
            "ATLAS",
            export.collection.version,
            "https://github.com/mitre-atlas/atlas-data",
        )
        return export

    def transform(self, raw):
        meta = self.meta
        nodes, edges = {}, []
        sources = [meta]
        lookup = {}
        if self.attack:
            lookup, version, checksum = load_stix(self.stix)
            stix = (
                provenance(self.stix, "ATT&CK", version)
                if self.stix
                else dict(
                    source="ATT&CK",
                    edition=version,
                    path=STIX_URL,
                    revision=checksum,
                    checksum=checksum,
                    source_url=STIX_URL,
                )
            )
            sources.append(stix)
        groups = {
            "Matrix": [raw.matrix],
            "Tactic": raw.tactics.values(),
            "Technique": raw.techniques.values(),
            "Mitigation": raw.mitigations.values(),
        }
        if self.cases:
            groups["CaseStudy"] = raw.case_studies.values()
        for label, objects in groups.items():
            for obj in objects:
                node = dict(
                    id=obj.id,
                    label=label,
                    name=obj.name,
                    description=obj.description or "",
                    locator=obj.id,
                    **meta,
                )
                if label == "CaseStudy":
                    granularity = obj.date_granularity.value
                    node["date"] = obj.date.isoformat()[
                        : {"Year": 4, "Month": 7, "Day": 10}[granularity]
                    ]
                ref = getattr(obj, "attack_reference", None)
                if ref:
                    # Direct cross-references come from ATLAS even without optional STIX.
                    node["attack_id"] = ref.id
                    key = f"ATT&CK:{ref.id}"
                    nodes[key] = dict(
                        id=key,
                        label="ExternalRef",
                        name=lookup.get(ref.id, ref.id),
                        url=str(ref.url),
                        locator=ref.id,
                        resolved=ref.id in lookup,
                        **(stix if ref.id in lookup else meta),
                    )
                    edges.append(edge("REFERENCES", obj.id, key, meta, obj.id))
                nodes[obj.id] = node
        for relationships in raw.relationships.values():
            for kind, rows in relationships.items():
                for pos, row in enumerate(rows):
                    a, b = row.source, row.target
                    if not self.cases and (
                        a in raw.case_studies or b in raw.case_studies
                    ):
                        continue
                    props = {"description": getattr(row, "description", None) or ""}
                    name = kind.name
                    locator = f"{a}/{name}/{b}"
                    if name == "EMPLOYS":
                        step = row.step_id or f"position-{pos}"
                        locator = f"{a}/{step}"
                        props.update(
                            step_id=step,
                            position=pos,
                            tactic=row.tactic,
                            leads_to=row.leads_to,
                        )
                        name, a, b = "DEMONSTRATED_BY", b, a
                    elif name == "SEQUENCES":
                        props["position"] = row.position
                    edges.append(edge(name, a, b, meta, locator, **props))
        return dict(
            nodes=list(nodes.values()), edges=edges, sources=sources, cases=self.cases
        )
