"""Publish a validated graph snapshot. Cloud calls require explicit flags."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.config import ROOT, connect
from src.graph.store import publish, report, rollback
from src.ingest.structured.mitre_atlas import AtlasNativeIngestor
from src.ingest.unstructured.owasp_llm import OWASPLLMIngestor

MAPPINGS = (
    ROOT
    / "www-project-top-10-for-large-language-model-applications/initiatives/data_gathering/mappings"
)


def options(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--atlas-yaml-path",
        type=Path,
        default=ROOT / "atlas-data/dist/ATLAS-latest.yaml",
    )
    parser.add_argument(
        "--owasp-atlas-mapping", type=Path, default=MAPPINGS / "MITREATLAS.md"
    )
    parser.add_argument(
        "--owasp-attack-mapping", type=Path, default=MAPPINGS / "MITREATT&CK.md"
    )
    parser.add_argument("--edition", default="legacy")
    parser.add_argument("--include-case-studies", action="store_true")
    parser.add_argument(
        "--include-attack",
        action="store_true",
        help="Download STIX if no local input is supplied",
    )
    parser.add_argument("--attack-stix", type=Path)
    parser.add_argument("--skip-atlas", action="store_true")
    parser.add_argument("--skip-owasp", action="store_true")
    parser.add_argument("--llm", action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument(
        "--embeddings", action=argparse.BooleanOptionalAction, default=False
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--rollback", action="store_true")
    action.add_argument("--report", action="store_true")
    return parser.parse_args(argv)


def build(args, stages=None):
    if stages is None:
        stages = {}
    if args.skip_atlas and args.skip_owasp:
        raise ValueError("Select at least one input")
    if args.skip_atlas and (
        args.include_attack or args.attack_stix or args.include_case_studies
    ):
        raise ValueError("Cannot enrich a skipped ATLAS input")
    if args.llm and args.skip_owasp:
        raise ValueError("Control classification requires OWASP")
    if not args.edition.strip():
        raise ValueError("Missing OWASP edition")
    inputs = {"atlas": args.owasp_atlas_mapping, "attack": args.owasp_attack_mapping}
    paths = [] if args.skip_owasp else list(inputs.values())
    if not args.skip_atlas:
        paths.append(args.atlas_yaml_path)
        if args.attack_stix:
            paths.append(args.attack_stix)
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Required input missing: {path}")
    stages["inputs"] = "completed"
    parts = {}
    if not args.skip_atlas:
        stages["atlas"] = "running"
        atlas = AtlasNativeIngestor(
            include_case_studies=args.include_case_studies,
            include_attack=args.include_attack or bool(args.attack_stix),
            stix_path=args.attack_stix,
        )
        parts["atlas"] = atlas.transform(atlas.load_source(args.atlas_yaml_path))
        stages["atlas"] = "completed"
        if args.include_attack or args.attack_stix:
            stages["stix"] = "completed"
    if not args.skip_owasp:
        stages["owasp"] = "running"
        owasp = OWASPLLMIngestor(edition=args.edition, use_llm=args.llm)
        raw = owasp.load_source(inputs)
        if args.llm:
            stages["llm"] = "running"
        parts["owasp"] = owasp.transform(raw)
        stages["owasp"] = "completed"
        if args.llm:
            stages["llm"] = "completed"
    return parts


def main():
    args = options()
    if args.rollback or args.report:
        with connect(read=not args.rollback) as driver:
            if args.rollback:
                rollback(driver)
            print(json.dumps(report(driver), indent=2))
        return
    stages = {
        k: "requested" if v else "skipped"
        for k, v in {
            "inputs": True,
            "atlas": not args.skip_atlas,
            "owasp": not args.skip_owasp,
            "stix": args.include_attack or args.attack_stix,
            "llm": args.llm,
            "publish": True,
            "embeddings": args.embeddings,
        }.items()
    }
    print(json.dumps(stages), flush=True)
    try:
        stages["inputs"] = "running"
        parts = build(args, stages)
        stages["publish"] = "running"
        with connect() as driver:
            if args.embeddings:
                stages["embeddings"] = "running"
            info = publish(driver, parts, embeddings=args.embeddings)
            stages["publish"] = "completed"
            if args.embeddings:
                print(json.dumps(info["vectors"]))
                stages["embeddings"] = "completed"
            print(json.dumps(report(driver), indent=2))
    except Exception as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        outcome = {"running": "failed", "requested": "blocked"}
        stages = {k: outcome.get(v, v) for k, v in stages.items()}
        raise SystemExit(1) from exc
    finally:
        print(json.dumps(stages))


if __name__ == "__main__":
    main()
