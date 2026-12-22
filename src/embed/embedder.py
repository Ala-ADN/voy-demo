"""Generate outside the transaction and publish a complete, consistent vector set."""

from src.config import DIMENSIONS, EMBED_MODEL, TEMPLATE
from src.graph.store import _activate, _lock

from .client import get_embedding
from .context_builder import CONTEXT_QUERY, context, fingerprint


def embed_nodes(driver, *, staged=None):
    state, _, _ = driver.execute_query(
        """MATCH (s:VoyState {id:'voy'}) RETURN s.active AS id,s.serial AS serial"""
    )
    if staged:
        sid, active, expected_serial = staged
    else:
        if not state or not state[0]["id"]:
            raise ValueError("No active snapshot")
        active = sid = state[0]["id"]
        expected_serial = state[0]["serial"]
    records, _, _ = driver.execute_query(CONTEXT_QUERY, snapshot=sid)
    if not records or any(r["snapshot"] != sid for r in records):
        raise ValueError("Missing or changed snapshot")
    cached, _, _ = driver.execute_query(
        """MATCH (s:VoyState {id:'voy'}),(n:VoyEntity)
        WHERE n.snapshot IN [s.active,s.previous] AND size(n.embedding)=$dim
        RETURN n.fingerprint AS key,n.embedding AS vector""",
        dim=DIMENSIONS,
    )
    cache = {row["key"]: row["vector"] for row in cached}
    rows = []
    calls = 0
    for record in records:
        text = context(record)
        key = fingerprint(text)
        if key not in cache:
            try:
                cache[key] = get_embedding(text, task_type="RETRIEVAL_DOCUMENT")
            except Exception as exc:
                raise RuntimeError(
                    f"Embedding failed for {record['id']}. No vectors published."
                ) from exc
            calls += 1
        rows.append(dict(id=record["id"], key=key, vector=cache[key]))

    def save(tx):
        current, _ = _lock(tx)
        serial = tx.run(
            "MATCH (s:VoyState {id:'voy'}) RETURN s.serial AS serial"
        ).single()["serial"]
        if current != active or serial != expected_serial + 1:
            raise ValueError("Graph changed during embedding. Retry.")
        result = tx.run(
            """UNWIND $rows AS row
            MATCH (n:VoyEntity {id:row.id,snapshot:$sid})
            SET n.embedding=row.vector,n.fingerprint=row.key
            RETURN count(n) AS total""",
            sid=sid,
            rows=rows,
        ).single(strict=True)
        if result["total"] != len(rows):
            raise ValueError("Embedding count mismatch")
        tx.run(
            """MATCH (p:VoySnapshot {id:$sid})
             SET p.embedding_model=$model,p.dimensions=$dim,p.template=$template""",
            sid=sid,
            model=EMBED_MODEL,
            dim=DIMENSIONS,
            template=TEMPLATE,
        ).consume()
        if staged:
            _activate(tx, sid, active)

    with driver.session() as session:
        session.execute_write(save)
    return {"eligible": len(rows), "provider_calls": calls, "cached": len(rows) - calls}
