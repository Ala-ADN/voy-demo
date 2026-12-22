"""Generate review candidates independently of stored nodes and optional STIX."""

from difflib import SequenceMatcher

from src.ingest.base import digest, edge


def candidates(ref, targets):
    ranked = []
    for target in targets:
        if target["label"] != ref["kind"]:
            continue
        name = ref["name"].casefold()
        other = target["name"].casefold()
        if ref["ref_id"] and target["id"] == ref["ref_id"]:
            method, score = "atlas_id", 1.0
        elif ref["ref_id"] and target.get("attack_id") == ref["ref_id"]:
            method, score = "atlas_cross_reference", 1.0
        elif name == other:
            method, score = "name", 1.0
        else:
            method, score = (
                "name_similarity",
                SequenceMatcher(None, name, other).ratio(),
            )
            if score < 0.7:
                continue
        ranked.append((-score, target["id"], method, target))
    for negative, _, method, target in sorted(ranked)[:3]:
        yield target, method, round(-negative, 4)


def proposals(nodes):
    targets = [n for n in nodes if n["label"] in ("Technique", "Tactic")]
    for ref in nodes:
        if ref["label"] != "Reference":
            continue
        for target, method, score in candidates(ref, targets):
            meta = {
                k: ref[k]
                for k in ("source", "edition", "revision", "path", "source_url")
            }
            # An unrelated source edit must not invalidate this individual assertion.
            evidence = digest(
                [
                    ref["name"],
                    ref["original_id"],
                    ref["ref_id"],
                    ref["url"],
                    ref["warning"],
                    ref["caveat"],
                    target["name"],
                    target["description"],
                    target.get("attack_id"),
                    method,
                    score,
                ]
            )
            yield edge(
                "SUGGESTS",
                ref["id"],
                target["id"],
                meta,
                ref["locator"],
                method=method,
                score=score,
                evidence=evidence,
                status="pending",
            )
