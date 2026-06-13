import yaml
from typing import Dict, Any, List, LiteralString, cast
import neo4j
from src.ingest.base import GenericStructuredIngestor
from atlas import schemas

class AtlasNativeIngestor(GenericStructuredIngestor):
    def __init__(self, driver: neo4j.Driver):
        self.driver = driver

    def load_source(self, file_path: str) -> schemas.AtlasExport:
        """Loads the YAML and validates it directly against MITRE's Pydantic schemas."""
        with open(file_path, "r", encoding="utf-8") as f:
            payload = yaml.safe_load(f)
            
        return schemas.AtlasExport(**payload)

    def transform(self, raw_data: schemas.AtlasExport) -> Dict[str, List[Dict[str, Any]]]:
        """Maps raw format into normalized dictionaries for nodes and edges.
        
        Matches the GenericStructuredIngestor contract exactly.
        """
        nodes = []
        edges = []

        # NODE PARSING
        for tactic_id, tactic in raw_data.tactics.items():
            nodes.append({
                "id": tactic.id,
                "label": "Tactic",
                "name": tactic.name,
                "description": tactic.description or ""
            })
            
        for tech_id, tech in raw_data.techniques.items():
            nodes.append({
                "id": tech.id,
                "label": "Technique",
                "name": tech.name,
                "description": tech.description or ""
            })
            
        for mit_id, mit in raw_data.mitigations.items():
            nodes.append({
                "id": mit.id,
                "label": "Mitigation",
                "name": mit.name,
                "description": mit.description or ""
            })
            
        for cs_id, cs in raw_data.case_studies.items():
            nodes.append({
                "id": cs.id,
                "label": "CaseStudy",
                "name": cs.name,
                "description": cs.description or ""
            })

        # EDGE PARSING
        for _, rels_by_type in raw_data.relationships.items():
            for rel_type, rel_list in rels_by_type.items():
                edge_label = rel_type.name.upper() 
                
                for rel in rel_list:
                    edges.append({
                        "id": f"rel-{rel.source}-{edge_label}-{rel.target}",
                        "source_ref": rel.source,
                        "target_ref": rel.target,
                        "type": edge_label
                    })

        return {"nodes": nodes, "edges": edges}

    def flush_to_graph(self, target_data: Dict[str, List[Dict[str, Any]]], provenance_meta: Dict[str, Any]) -> None:
        """Executes Cypher batches using the native Neo4j driver."""
        labels = ["Tactic", "Technique", "Mitigation", "CaseStudy"]
        
        for label in labels:
            subset = [n for n in target_data["nodes"] if n["label"] == label]
            if not subset:
                continue
            
            node_query = f"""
            UNWIND $nodes AS node
            MERGE (n:{label} {{id: node.id}})
            SET n.name = node.name,
                n.description = node.description,
                n.source_commit = $meta.commit,
                n.ingested_at = $meta.timestamp
            """
            # hacky cast to suppress Pylance overzealous warning, slight security risk from untrusted input tho
            self.driver.execute_query(cast(LiteralString, node_query), nodes=subset, meta=provenance_meta)

        edge_query = """
        UNWIND $edges AS edge
        MATCH (source {id: edge.source_ref})
        MATCH (target {id: edge.target_ref})
        CALL apoc.create.relationship(source, edge.type, {
            id: edge.id,
            source_commit: $meta.commit,
            ingested_at: $meta.timestamp
        }, target) YIELD rel
        RETURN count(rel)
        """
        self.driver.execute_query(cast(LiteralString, edge_query), edges=target_data["edges"], meta=provenance_meta)