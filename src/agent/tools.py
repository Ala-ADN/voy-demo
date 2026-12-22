"""Bounded, read-only analyst operations shared by ADK and the CLI."""

import logging
import os
import re
import time
from collections import defaultdict
from functools import cache

from neo4j import RoutingControl

from src.config import DIMENSIONS, EMBED_MODEL, TEMPLATE, connect
from src.embed.client import get_embedding
from src.graph import queries as q


@cache
def reader():
    return connect(read=True)


def rows(query, **params):
    records, _, _ = reader().execute_query(
        query, parameters_=params, routing_=RoutingControl.READ
    )
    return [dict(r) for r in records]


def items(query, **params):
    return [r["item"] for r in rows(query, **params)]


def detail(key):
    found = items(q.DETAIL, id=key.strip())
    if len(found) > 1:
        raise ValueError("Specify the OWASP edition with @edition")
    return found[0] if found else None


def get_technique_detail(technique_id: str):
    node = detail(technique_id)
    return node if node and node["label"] == "Technique" else {"status": "not_found"}


def get_mitigations_for_technique(technique_id: str, owner: str = "ANY"):
    return items(q.MITIGATIONS, id=technique_id, owner=owner)


def get_case_studies_for_technique(technique_id: str):
    state = rows(
        "MATCH (s:VoyState {id:'voy'}),(p:VoySnapshot {id:s.active}) RETURN p.cases AS enabled"
    )
    if not state or not state[0]["enabled"]:
        return {"status": "disabled", "items": []}
    data = items(q.CASES, id=technique_id)
    return {"status": "ok" if data else "empty", "items": data}


def get_techniques_by_tactic(tactic: str):
    return items(q.TACTICS, id=tactic)


def review_queue():
    return items(q.CLAIMS, id=None)


def get_owasp_vuln(vuln_id: str):
    risk = detail(vuln_id)
    if not risk or risk["label"] != "OWASPVuln":
        return {"status": "not_found"}
    claims = items(q.CLAIMS, id=risk["id"])
    accepted = {
        c["candidate"]["id"]: c["candidate"]
        for c in claims
        if c["proposal"] and c["proposal"]["status"] == "accepted"
    }
    return dict(
        risk,
        claims=claims,
        controls=items(q.CONTROLS, id=risk["id"]),
        reviewed=list(accepted.values()),
    )


def search_techniques(query: str, mode=None):
    """Use exact ID routing first. Combined ranking uses reciprocal rank fusion."""
    start = time.monotonic()
    calls = 0
    mode = mode or os.getenv("VOY_SEARCH", "lexical")
    if mode not in {"lexical", "vector", "combined"}:
        raise ValueError("Unknown search mode")
    query = query.strip()[:250]
    if re.fullmatch(r"AML\.[\w.]+", query, re.I):
        hit = get_technique_detail(query.upper())
        return {
            "mode": "exact",
            "items": [hit] if hit.get("id") else [],
            "provider_calls": 0,
        }
    words = re.findall(r"\w+", query)
    if not words:
        return {"mode": "lexical", "items": [], "provider_calls": 0}
    phrase = " OR ".join(f'"{w}"' for w in words)
    lexical = rows(q.LEXICAL, phrase=phrase)
    vector = []
    if mode != "lexical":
        try:
            if rows(q.READY, model=EMBED_MODEL, dim=DIMENSIONS, template=TEMPLATE):
                calls += 1
                vector = rows(q.VECTOR, vector=get_embedding(query))
        except Exception as exc:
            logging.warning(
                "Vector search unavailable (%s). Using lexical results.",
                type(exc).__name__,
            )
        if not vector:
            mode = "lexical_fallback"
    scores = defaultdict(float)
    for ranking in [vector] if mode == "vector" else [lexical, vector]:
        for rank, hit in enumerate(ranking, 1):
            scores[hit["id"]] += 1 / (60 + rank)
    ids = sorted(scores, key=lambda key: (-scores[key], key))[:5]
    hits = items(q.LOOKUP, ids=ids) if ids else []
    return {
        "mode": mode,
        "items": sorted(hits, key=lambda n: ids.index(n["id"])),
        "latency_ms": round((time.monotonic() - start) * 1000),
        "provider_calls": calls,
    }


def get_subgraph(node_id: str, hops: int = 1):
    root = detail(node_id)
    if not root:
        return {"status": "not_found", "nodes": [], "edges": []}
    nodes = {root["id"]: {k: root.get(k) for k in ("id", "label", "name", "text")}}
    edges = {}
    frontier = list(nodes)
    for _ in range(max(1, min(3, hops))):
        if not frontier:
            break
        batch = rows(q.NEIGHBORS, frontier=frontier)
        frontier = []
        for edge in batch:
            if edge["id"] in edges:
                continue
            if len(edges) >= 50:
                return {
                    "status": "truncated",
                    "nodes": list(nodes.values()),
                    "edges": list(edges.values()),
                }
            node = edge.pop("neighbor")
            if node["id"] not in nodes:
                nodes[node["id"]] = node
                frontier.append(node["id"])
            edges[edge["id"]] = edge
    return {
        "status": "ok" if edges else "empty",
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
    }


def get_schema():
    return rows("""MATCH (a:VoyLive)-[r]->(b)
        RETURN a.label AS source,type(r) AS relationship,b.label AS target,count(*) AS total""")


def lookup(key: str):
    """Project evidence directly. A search hit never establishes a relationship."""
    key = key.strip()
    if re.match(r"^(AML\.|LLM\d)", key, re.I):
        prefix, sep, edition = key.partition("@")
        key = prefix.upper() + sep + edition
    node = detail(key)
    if not node:
        if re.match(r"^(AML\.|LLM\d|REF-|CTRL-)", key):
            return {"status": "not_found"}
        return dict(status="search", **search_techniques(key))
    uid = node["id"]
    if node["label"] == "Technique":
        return dict(
            status="ok",
            node=node,
            mitigations=get_mitigations_for_technique(uid),
            cases=get_case_studies_for_technique(uid),
            children=items(q.CHILDREN, id=uid),
        )
    if node["label"] == "OWASPVuln":
        return dict(
            status="ok",
            node=get_owasp_vuln(uid),
            independent_search=search_techniques(node["name"]),
        )
    if node["label"] == "Tactic":
        return dict(status="ok", node=node, techniques=get_techniques_by_tactic(uid))
    return dict(status="ok", node=node)
