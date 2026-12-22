"""List OWASP mapping evidence or record a human review decision."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.tools import get_owasp_vuln, review_queue
from src.config import connect
from src.graph.store import decide


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list", help="Show source references and candidates")
    listing.add_argument("risk", nargs="?", help="Optional risk ID, e.g. LLM01")
    decision = commands.add_parser(
        "decide", help="Record a decision on the evidence shown"
    )
    decision.add_argument("claim", help="proposal.id from the listed candidate")
    decision.add_argument("evidence", help="proposal.evidence from the same candidate")
    decision.add_argument("status", choices=["accepted", "rejected", "uncertain"])
    decision.add_argument("--note", required=True)
    args = parser.parse_args(argv)
    if args.command == "list":
        if args.risk:
            risk = get_owasp_vuln(args.risk)
            if "claims" not in risk:
                parser.error("Unknown OWASP risk")
            claims = risk["claims"]
        else:
            claims = review_queue()
        print(json.dumps(claims, indent=2))
        return
    try:
        with connect() as driver:
            decide(driver, args.claim, args.evidence, args.status, args.note)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"Recorded {args.status} for {args.claim}")


if __name__ == "__main__":
    main()
