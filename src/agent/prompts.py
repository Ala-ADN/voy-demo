"""Render citations from tool evidence, with no free-form model assertions."""

import json
import logging
import os
import re

from src.config import GEN_MODEL
from src.embed.client import client

from .tools import lookup


def citation(node):
    link = node.get("source_url")
    name = f"{node['id']} · {node.get('name') or node.get('text')}"
    return f"[{name}]({link})" if link else name


def select_technique(question, candidates):
    """Gemini can select an existing search hit. Its prose never becomes evidence."""
    if not candidates or os.getenv("VOY_ASSISTED_SEARCH") != "1":
        return None
    choices = {c["id"]: c["name"] for c in candidates}
    try:
        response = client().models.generate_content(
            model=GEN_MODEL,
            contents=(
                "Select a single relevant technique for this question. Return JSON "
                'with an "id" from the given results or null if ambiguous. '
                + json.dumps({"question": question, "results": choices})
            ),
            config={"response_mime_type": "application/json"},
        )
        selected = json.loads(response.text)["id"]
        return selected if isinstance(selected, str) and selected in choices else None
    except Exception as exc:
        logging.warning(
            "Using search results without selection (%s)", type(exc).__name__
        )
        return None


def answer(question):
    ids = re.findall(
        r"\b(?:LLM\d{2}(?:@[\w.-]+)?|AML\.[A-Z]+\d+(?:\.\d+)?)\b", question, re.I
    )
    lines = []
    for key in list(dict.fromkeys(ids))[:5] or [question]:
        result = lookup(key)
        if result["status"] == "not_found":
            lines.append(f"No record for {key} in the active snapshot.")
            continue
        if result["status"] == "search":
            selected = select_technique(question, result["items"])
            if selected:
                lines.append("Suggested search match")
                lines.append(answer(selected))
                continue
            lines.append(
                "Independent search results"
                if result["items"]
                else "No matching records."
            )
            lines.extend(citation(n) for n in result["items"])
            continue
        node = result["node"]
        lines.append(f"{citation(node)} · {node['edition']}")
        if node["label"] == "OWASPVuln":
            if not node["reviewed"]:
                lines.append("No reviewed ATLAS link is available for this risk.")
            for claim in node["claims"]:
                if claim["proposal"] and claim["proposal"]["status"] == "accepted":
                    lines.append(
                        f"Reviewed link via {citation(claim['reference'])} → {citation(claim['candidate'])}"
                    )
            lines.append(
                "Independent name search. These results do not establish a mapping."
            )
            lines.extend(citation(t) for t in result["independent_search"]["items"])
            lines.extend(
                f"{citation(c)} · suggested owner {c['owner']}"
                for c in node["controls"]
            )
        elif node["label"] == "Technique":
            lines.append(node["description"])
            lines.extend(
                f"{citation(m)} · owner {m['owner']} · {m['applicability']}"
                for m in result["mitigations"]
            )
            if not result["mitigations"]:
                lines.append("No direct mitigation records.")
            lines.extend(
                f"{citation(c)} · {c['date']}" for c in result["cases"]["items"]
            )
            if result["cases"]["status"] != "ok":
                lines.append("Case studies " + result["cases"]["status"])
        else:
            lines.append(node.get("description") or "")
            lines.extend(citation(t) for t in result.get("techniques", []))
    return "\n\n".join(lines)
