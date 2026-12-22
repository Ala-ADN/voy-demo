"""OWASP source assertions are independent of any candidate mappings."""

from pathlib import Path

from src.ingest.base import digest, edge, provenance

from ._llm_extractor import extract_controls
from ._markdown_parser import parse_mapping_file

REPO = (
    "https://github.com/OWASP/www-project-top-10-for-large-language-model-applications"
)


class OWASPLLMIngestor:
    def __init__(self, *, edition="legacy", use_llm=False):
        self.edition = edition
        self.use_llm = use_llm

    def load_source(self, paths):
        return [
            (
                key,
                provenance(path, "OWASP", self.edition, REPO),
                parse_mapping_file(Path(path).read_text(encoding="utf8"), str(path)),
            )
            for key, path in paths.items()
        ]

    def transform(self, raw):
        nodes, edges, sources = {}, [], []
        for key, meta, risks in raw:
            sources.append(meta)
            for item in risks:
                risk = f"{item.id}@{self.edition}"
                if risk in nodes and nodes[risk]["name"] != item.name:
                    raise ValueError(f"Inconsistent OWASP edition for {risk}")
                nodes.setdefault(
                    risk,
                    dict(
                        id=risk,
                        alias=item.id,
                        label="OWASPVuln",
                        name=item.name,
                        description=item.description,
                        locator=item.id,
                        **meta,
                    ),
                )
                for ref in item.refs:
                    ref_id = (
                        "REF-"
                        + digest(
                            [risk, key, ref.kind, ref.original_id or ref.name, ref.url]
                        )[:24]
                    )
                    if ref_id in nodes and nodes[ref_id]["name"] != ref.name:
                        raise ValueError(f"Conflicting references for {ref_id}")
                    nodes[ref_id] = dict(
                        id=ref_id,
                        label="Reference",
                        kind=ref.kind,
                        ref_id=ref.id,
                        original_id=ref.original_id,
                        name=ref.name,
                        warning=ref.warning,
                        url=ref.url,
                        locator=item.id,
                        caveat=item.caveat,
                        **meta,
                    )
                    edges.append(edge("CITES", risk, ref_id, meta, item.id))
                for text in item.mitigation_bullets:
                    cid = "CTRL-" + digest([risk, key, text])[:24]
                    nodes[cid] = dict(
                        id=cid,
                        label="OWASPControl",
                        text=text,
                        locator=item.id,
                        owner="UNKNOWN",
                        control_type="UNKNOWN",
                        **meta,
                    )
                    edges.append(edge("HAS_CONTROL", risk, cid, meta, item.id))
        if self.use_llm:
            for node in list(nodes.values()):
                if node["label"] == "OWASPVuln":
                    controls = [
                        nodes[e["end"]]
                        for e in edges
                        if e["start"] == node["id"] and e["type"] == "HAS_CONTROL"
                    ]
                    extract_controls(controls, node["name"])
        return dict(
            nodes=list(nodes.values()),
            edges=list({e["id"]: e for e in edges}.values()),
            sources=sources,
        )
