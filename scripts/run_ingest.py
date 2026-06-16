import argparse
import os
import logging
import subprocess
from datetime import datetime, timezone
from neo4j import GraphDatabase
import sys
from pathlib import Path

project_root = str(Path(__file__).parent.parent)
if project_root not in sys.path:
    sys.path.insert(0, project_root)
from src.ingest.structured.mitre_atlas import AtlasNativeIngestor
from src.ingest.unstructured.owasp_llm import OWASPLLMIngestor

def get_git_commit(path: str) -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path).decode().strip()
    except Exception:
        return "unknown_commit"

def main():
    parser = argparse.ArgumentParser(description="Run ATLAS + OWASP ingestion into Neo4j.")
    parser.add_argument(
        "--atlas-yaml-path",
        default="atlas-data/dist/ATLAS-latest.yaml",
        help="Path to the ATLAS YAML export.",
    )
    parser.add_argument(
        "--include-attack",
        action="store_true",
        help="Include ATT&CK ExternalRef nodes and REFERENCES edges in the graph.",
    )
    parser.add_argument(
        "--include-case-studies",
        action="store_true",
        help="Include ATLAS case study nodes and their relationships in the graph.",
    )
    parser.add_argument(
        "--skip-atlas",
        action="store_true",
        help="Skip ATLAS ingestion (useful when re-running OWASP only).",
    )
    parser.add_argument(
        "--skip-owasp",
        action="store_true",
        help="Skip OWASP ingestion.",
    )
    parser.add_argument(
        "--owasp-atlas-mapping",
        default="www-project-top-10-for-large-language-model-applications/initiatives/data_gathering/mappings/MITREATLAS.md",
        help="Path to the OWASP→ATLAS mapping markdown.",
    )
    parser.add_argument(
        "--owasp-attack-mapping",
        default="www-project-top-10-for-large-language-model-applications/initiatives/data_gathering/mappings/MITREATT&CK.md",
        help="Path to the OWASP→ATT&CK mapping markdown.",
    )
    parser.add_argument(
        "--no-embeddings",
        action="store_true",
        help="Disable embedding-based resolution (useful if embeddings haven't been generated yet).",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable LLM-based resolution and control tagging (deterministic only).",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    AUTH = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "your_password"))

    print("🔌 Connecting to Neo4j...")

    with GraphDatabase.driver(URI, auth=AUTH) as driver:
        driver.verify_connectivity()

        provenance_meta = {
            "commit": get_git_commit("."),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        # ──────────────────────────────────────────────────────────
        #  Phase 1: ATLAS structured ingestion
        # ──────────────────────────────────────────────────────────
        if not args.skip_atlas:
            atlas_yaml_path = args.atlas_yaml_path
            if not os.path.exists(atlas_yaml_path):
                raise FileNotFoundError(f"Cannot find {atlas_yaml_path}. Is the submodule updated?")

            atlas_provenance = {
                "commit": get_git_commit("atlas-data"),
                "timestamp": provenance_meta["timestamp"],
            }

            ingestor = AtlasNativeIngestor(
                driver,
                include_attack=args.include_attack,
                include_case_studies=args.include_case_studies,
            )

            print(f"📄 Loading and validating ATLAS YAML from {atlas_yaml_path}...")
            atlas_export = ingestor.load_source(atlas_yaml_path)

            print("⚙️ Transforming into property graph format...")
            graph_data = ingestor.transform(atlas_export)

            node_count = len(graph_data['nodes'])
            edge_count = len(graph_data['edges'])
            print(f"🚀 Flushing {node_count} nodes and {edge_count} edges to Neo4j...")
            ingestor.flush_to_graph(graph_data, atlas_provenance)
            print("✅ ATLAS ingestion complete!")
        else:
            print("⏭️  Skipping ATLAS ingestion (--skip-atlas)")

        # ──────────────────────────────────────────────────────────
        #  Phase 2: OWASP unstructured ingestion
        # ──────────────────────────────────────────────────────────
        if not args.skip_owasp:
            file_paths: dict[str, str] = {}

            if os.path.exists(args.owasp_atlas_mapping):
                file_paths["atlas_mapping"] = args.owasp_atlas_mapping
            else:
                print(f"⚠️  OWASP ATLAS mapping not found: {args.owasp_atlas_mapping}")

            if os.path.exists(args.owasp_attack_mapping):
                file_paths["attack_mapping"] = args.owasp_attack_mapping
            else:
                print(f"⚠️  OWASP ATT&CK mapping not found: {args.owasp_attack_mapping}")

            if not file_paths:
                print("❌ No OWASP mapping files found — skipping OWASP ingestion.")
            else:
                owasp_ingestor = OWASPLLMIngestor(
                    driver,
                    use_embeddings=not args.no_embeddings,
                    use_llm=not args.no_llm,
                )

                print(f"📄 Loading OWASP mapping files: {list(file_paths.keys())}...")
                parsed = owasp_ingestor.load_source(file_paths)

                total_vulns = sum(len(v) for v in parsed.values())
                print(f"⚙️  Transforming {total_vulns} OWASP vulnerabilities (3-pass pipeline)...")
                owasp_data = owasp_ingestor.transform(parsed)

                node_count = len(owasp_data['nodes'])
                edge_count = len(owasp_data['edges'])
                print(f"🚀 Flushing {node_count} nodes and {edge_count} edges to Neo4j...")
                owasp_ingestor.flush_to_graph(owasp_data, provenance_meta)
                print("✅ OWASP ingestion complete!")
        else:
            print("⏭️  Skipping OWASP ingestion (--skip-owasp)")

        print("🎉 All ingestion phases complete!")

if __name__ == "__main__":
    main()