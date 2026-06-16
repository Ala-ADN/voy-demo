"""Build natural-language graph context strings for embedding."""

from __future__ import annotations

from typing import cast, LiteralString
import neo4j


class GraphContextBuilder:
    """Serializes a node's local graph neighbourhood into natural language."""

    def __init__(self, driver: neo4j.Driver) -> None:
        self.driver = driver

    def build(self, node_id: str, label: str) -> str:
        if label in ("Technique", "SubTechnique"):
            return self._build_technique_context(node_id)
        elif label == "Mitigation":
            return self._build_mitigation_context(node_id)
        elif label == "OWASPVuln":
            return self._build_owasp_vuln_context(node_id)
        else:
            raise ValueError(f"Unsupported label for embedding: {label}")

    def _build_technique_context(self, node_id: str) -> str:
        query = """
        MATCH (t {id: $id})
        OPTIONAL MATCH (tac:Tactic)-[:USES_TECHNIQUE]->(t)
        OPTIONAL MATCH (sub:SubTechnique)-[:SUBTECHNIQUE_OF]->(t)
        OPTIONAL MATCH (t)-[:MITIGATED_BY]->(m:Mitigation)
        OPTIONAL MATCH (t)-[:DEMONSTRATED_BY]->(cs:CaseStudy)
        OPTIONAL MATCH (ov:OWASPVuln)-[:MAPS_TO]->(t)
        OPTIONAL MATCH (t)-[:TARGETS]->(c:AiComponent)
        RETURN t.name AS name, t.description AS description,
               collect(DISTINCT tac.name) AS tactics,
               collect(DISTINCT sub.name) AS subtechniques,
               collect(DISTINCT {name: m.name, owner: m.owner}) AS mitigations,
               collect(DISTINCT cs.name) AS case_studies,
               collect(DISTINCT {id: ov.id, name: ov.name}) AS owasp_mappings,
               collect(DISTINCT c.name) AS ai_components
        """
        records, _, _ = self.driver.execute_query(cast(LiteralString, query), id=node_id)
        if not records:
            return ""

        r = records[0]
        lines = [
            f"Technique: {r['name']}",
            f"Description: {r['description']}",
        ]
        if r["tactics"]:
            lines.append(f"Tactic: {', '.join([x for x in r['tactics'] if x])}")
        if r["subtechniques"]:
            lines.append(f"Sub-techniques: {', '.join([x for x in r['subtechniques'] if x])}")
        if r["mitigations"]:
            mits = [f"{m['name']} (owner: {m['owner']})" for m in r["mitigations"] if m.get('name')]
            if mits:
                lines.append(f"Mitigations: {', '.join(mits)}")
        if r["case_studies"]:
            lines.append(f"Case studies: {', '.join([x for x in r['case_studies'] if x])}")
        if r["owasp_mappings"]:
            owasps = [f"{o['id']} {o['name']}" for o in r["owasp_mappings"] if o.get('id')]
            if owasps:
                lines.append(f"OWASP mappings: {', '.join(owasps)}")
        if r["ai_components"]:
            lines.append(f"AI components targeted: {', '.join([x for x in r['ai_components'] if x])}")

        return "\n".join(lines)

    def _build_mitigation_context(self, node_id: str) -> str:
        query = """
        MATCH (m:Mitigation {id: $id})
        OPTIONAL MATCH (t:Technique)-[:MITIGATED_BY]->(m)
        OPTIONAL MATCH (tac:Tactic)-[:USES_TECHNIQUE]->(t)
        RETURN m.name AS name, m.description AS description, m.owner AS owner,
               collect(DISTINCT {name: t.name, tactic: tac.name}) AS mitigates
        """
        records, _, _ = self.driver.execute_query(cast(LiteralString, query), id=node_id)
        if not records:
            return ""

        r = records[0]
        lines = [
            f"Mitigation: {r['name']}",
            f"Description: {r['description']}",
            f"Owner: {r['owner']}",
        ]
        if r["mitigates"]:
            techs = [f"{t['name']} ({t['tactic'] or 'Unknown'})" for t in r["mitigates"] if t.get('name')]
            if techs:
                lines.append(f"Mitigates techniques: {', '.join(techs)}")

        return "\n".join(lines)

    def _build_owasp_vuln_context(self, node_id: str) -> str:
        query = """
        MATCH (v:OWASPVuln {id: $id})
        OPTIONAL MATCH (v)-[:MAPS_TO]->(t:Technique)
        OPTIONAL MATCH (v)-[:HAS_CONTROL]->(c:OWASPControl)
        RETURN v.id AS id, v.name AS name, v.description AS description,
               collect(DISTINCT {id: t.id, name: t.name}) AS techniques,
               collect(DISTINCT {text: c.text, owner: c.owner}) AS controls
        """
        records, _, _ = self.driver.execute_query(cast(LiteralString, query), id=node_id)
        if not records:
            return ""

        r = records[0]
        lines = [
            f"OWASP Vulnerability: {r['id']} — {r['name']}",
            f"Description: {r['description']}",
        ]
        if r["techniques"]:
            techs = [f"{t['id']} {t['name']}" for t in r["techniques"] if t.get('id')]
            if techs:
                lines.append(f"ATLAS techniques: {', '.join(techs)}")
        if r["controls"]:
            ctrls = [f"{c['text']} (owner: {c['owner']})" for c in r["controls"] if c.get('text')]
            if ctrls:
                lines.append(f"Controls: {', '.join(ctrls)}")

        return "\n".join(lines)