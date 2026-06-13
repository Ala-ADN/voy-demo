import os
import subprocess
from datetime import datetime, timezone
from neo4j import GraphDatabase
import sys
from pathlib import Path

project_root = str(Path(__file__).parent.parent)
if project_root not in sys.path:
    sys.path.insert(0, project_root)
from src.ingest.structured.mitre_atlas import AtlasNativeIngestor

def get_git_commit(path: str) -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path).decode().strip()
    except Exception:
        return "unknown_commit"

def main():
    atlas_yaml_path = "atlas-data/dist/ATLAS-latest.yaml"
    
    if not os.path.exists(atlas_yaml_path):
        raise FileNotFoundError(f"Cannot find {atlas_yaml_path}. Is the submodule updated?")

    provenance_meta = {
        "commit": get_git_commit("atlas-data"),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    AUTH = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "your_password"))

    print("🔌 Connecting to Neo4j...")
    
    # Use the native driver directly
    with GraphDatabase.driver(URI, auth=AUTH) as driver:
        # Optional: fail fast if the DB is down
        driver.verify_connectivity() 
        
        ingestor = AtlasNativeIngestor(driver)
        
        print(f"📄 Loading and validating ATLAS YAML from {atlas_yaml_path}...")
        atlas_export = ingestor.load_source(atlas_yaml_path)
        
        print("⚙️ Transforming into property graph format...")
        graph_data = ingestor.transform(atlas_export)
        
        node_count = len(graph_data['nodes'])
        edge_count = len(graph_data['edges'])
        print(f"🚀 Flushing {node_count} nodes and {edge_count} edges to Neo4j...")
        
        ingestor.flush_to_graph(graph_data, provenance_meta)
        print("✅ Graph population complete!")

if __name__ == "__main__":
    main()