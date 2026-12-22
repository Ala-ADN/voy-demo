"""Transactional snapshot publication, rollback, and append-only review history."""

import json
from collections import defaultdict
from uuid import uuid4

from src.graph.schema import KINDS, LABELS
from src.ingest.base import digest
from src.ingest.unstructured._id_resolver import proposals


def prepare(parts):
    nodes = [n for part in parts.values() for n in part["nodes"]]
    edges = [e for part in parts.values() for e in part["edges"]] + list(
        proposals(nodes)
    )
    labels = {n["id"]: n["label"] for n in nodes}
    if not nodes or len(nodes) != len(labels) or not set(labels.values()) <= LABELS:
        raise ValueError("Empty, repeated or unsupported node identity")
    if len({e["id"] for e in edges}) != len(edges):
        raise ValueError("Duplicate assertion identity")
    for e in edges:
        if e["type"] not in KINDS or e["start"] not in labels or e["end"] not in labels:
            raise ValueError(f"Invalid relationship or unmatched endpoint: {e['id']}")
    return nodes, edges, labels


def current(driver):
    records, _, _ = driver.execute_query("""
        MATCH (s:VoyState {id:'voy'})
        OPTIONAL MATCH (p:VoySnapshot {id:s.active})
        RETURN s.active AS id, p.parts AS parts""")
    if not records:
        raise ValueError("Apply the schema first")
    return records[0]["id"], json.loads(records[0]["parts"] or "{}")


def _lock(tx):
    row = tx.run("""MATCH (s:VoyState {id:'voy'})
        SET s.serial=coalesce(s.serial,0)+1 RETURN s.active AS active,s.previous AS previous""").single(
        strict=True
    )
    return row["active"], row["previous"]


def _restore_reviews(tx, new):
    # Reapply the latest decision for the same claim only while evidence agrees.
    tx.run(
        """MATCH (:VoyEntity {snapshot:$new})-[r:SUGGESTS]->()
        OPTIONAL MATCH (d:VoyReview {claim:r.id})
        WITH r,d ORDER BY d.at DESC
        WITH r,head(collect(d)) AS last
        SET r.status=CASE WHEN last IS NULL THEN 'pending'
             WHEN last.evidence=r.evidence THEN last.status ELSE 'changed' END,
            r.note=last.note""",
        new=new,
    ).consume()


def _activate(tx, new, old):
    tx.run("MATCH (n:VoyLive) REMOVE n:VoyLive:VoySearch").consume()
    tx.run(
        """MATCH (n:VoyEntity {snapshot:$new}) SET n:VoyLive
        FOREACH (_ IN CASE WHEN n:VoyTechnique THEN [1] ELSE [] END | SET n:VoySearch)""",
        new=new,
    ).consume()
    tx.run(
        """MATCH (s:VoyState {id:'voy'}) SET s.previous=$old, s.active=$new""",
        old=old,
        new=new,
    ).consume()


def rollback(driver):
    def switch(tx):
        old, previous = _lock(tx)
        if not previous:
            raise ValueError("No previous snapshot")
        _restore_reviews(tx, previous)
        # Reviews may have changed since the archived vector set was published.
        tx.run(
            "MATCH (s:VoySnapshot {id:$sid}) REMOVE s.template", sid=previous
        ).consume()
        _activate(tx, previous, old)
        return previous

    with driver.session() as session:
        return session.execute_write(switch)


def _changes(before, after):
    # Ignore whole-file revision changes when comparing individual source facts.
    def index(parts):
        return {
            (k, row["id"]): digest(
                {
                    p: v
                    for p, v in row.items()
                    if p not in {"revision", "checksum", "source_url"}
                }
            )
            for part in parts.values()
            for k in ("nodes", "edges")
            for row in part[k]
        }

    a, b = index(before), index(after)
    return dict(
        added=len(b.keys() - a.keys()),
        removed=len(a.keys() - b.keys()),
        changed=sum(a[k] != b[k] for k in a.keys() & b.keys()),
    )


def publish(driver, updates, *, embeddings=False):
    old, before = current(driver)
    parts = {**before, **updates}
    nodes, edges, labels = prepare(parts)
    sid = uuid4().hex
    by_label, by_type = defaultdict(list), defaultdict(list)
    for n in nodes:
        by_label[n["label"]].append(n)
    for e in edges:
        by_type[labels[e["start"]], e["type"], labels[e["end"]]].append(e)
    refs = {n["id"] for n in by_label["Reference"]}
    report = dict(
        snapshot=sid,
        previous=old,
        nodes=len(nodes),
        edges=len(edges),
        changes=_changes(before, parts),
        sources=[m for p in parts.values() for m in p["sources"]],
        cases=parts.get("atlas", {}).get("cases", False),
        unresolved=len(refs - {e["start"] for e in edges if e["type"] == "SUGGESTS"}),
        warnings=sum(bool(n["warning"]) for n in by_label["Reference"]),
        rejected_records=0,
        evaluation="deferred",
    )

    def write(tx):
        if _lock(tx)[0] != old:
            raise ValueError("Active snapshot changed during import. Retry.")
        tx.run(
            """CREATE (:VoySnapshot {id:$sid,parts:$parts,report:$report,created:datetime(),cases:$cases})""",
            sid=sid,
            parts=json.dumps(parts),
            report=json.dumps(report),
            cases=report["cases"],
        ).consume()
        for label, rows in by_label.items():
            result = tx.run(
                f"""UNWIND $rows AS row
               MERGE (n:VoyEntity:Voy{label} {{snapshot:$sid,id:row.id}})
               SET n += row RETURN count(n) AS total""",
                rows=rows,
                sid=sid,
            ).single(strict=True)
            if result["total"] != len(rows):
                raise ValueError("Node write count mismatch")
        for (a, kind, b), rows in by_type.items():
            result = tx.run(
                f"""UNWIND $rows AS row
                MATCH (a:VoyEntity:Voy{a} {{snapshot:$sid,id:row.start}})
                MATCH (b:VoyEntity:Voy{b} {{snapshot:$sid,id:row.end}})
                MERGE (a)-[r:{kind} {{id:row.id}}]->(b)
                SET r += row RETURN count(r) AS total""",
                rows=rows,
                sid=sid,
            ).single(strict=True)
            if result["total"] != len(rows):
                raise ValueError(f"{kind} write count mismatch")
        _restore_reviews(tx, sid)
        if not embeddings:
            _activate(tx, sid, old)
        return tx.run(
            "MATCH (s:VoyState {id:'voy'}) RETURN s.serial AS serial"
        ).single()["serial"]

    with driver.session() as session:
        serial = session.execute_write(write)
    if embeddings:
        from src.embed.embedder import embed_nodes

        # Remote calls run outside the write transaction. The staging graph is
        # invisible until all vectors and the new live labels commit together.
        try:
            report["vectors"] = embed_nodes(driver, staged=(sid, old, serial))
        except Exception:
            driver.execute_query(
                """MATCH (s:VoyState {id:'voy'}),(p:VoySnapshot {id:$sid})
                WHERE coalesce(s.active,'')<>p.id AND coalesce(s.previous,'')<>p.id
                MATCH (n:VoyEntity {snapshot:p.id}) DETACH DELETE n,p""",
                sid=sid,
            )
            raise
    return report


def decide(driver, claim, evidence, status, note):
    if status not in {"accepted", "rejected", "uncertain"} or not note.strip():
        raise ValueError("Choose a decision and supply a review note")

    def write(tx):
        _lock(tx)
        result = tx.run(
            """MATCH (:VoyLive:VoyReference)-[r:SUGGESTS {id:$claim,evidence:$evidence}]->(t)
            MATCH (p:VoySnapshot {id:t.snapshot})
            SET r.status=$status,r.note=$note
            REMOVE p.template
            CREATE (:VoyReview {id:randomUUID(),at:datetime(),claim:$claim,evidence:$evidence,
                   status:$status,note:$note,snapshot:t.snapshot})
            RETURN count(r) AS n""",
            claim=claim,
            evidence=evidence,
            status=status,
            note=note,
        ).single(strict=True)
        if result["n"] != 1:
            raise ValueError("Claim changed. Reload the evidence.")

    with driver.session() as session:
        session.execute_write(write)


def report(driver):
    rows, _, _ = (
        driver.execute_query("""MATCH (s:VoyState {id:'voy'}), (p:VoySnapshot {id:s.active})
        OPTIONAL MATCH (n:VoyLive) WHERE n.label IN ['Technique','Mitigation','OWASPVuln']
        RETURN p.report AS report, s.previous AS previous, toString(p.created) AS created,
               count(n.embedding) AS embedded,count(n) AS eligible,
               p.embedding_model AS model,p.template AS template""")
    )
    if not rows:
        return {"status": "empty"}
    data = dict(rows[0])
    result = json.loads(data.pop("report"))
    statuses, _, _ = driver.execute_query("""MATCH (:VoyLive)-[r:SUGGESTS]->()
                     RETURN r.status AS status,count(*) AS total""")
    return {**result, **data, "reviews": {r["status"]: r["total"] for r in statuses}}
