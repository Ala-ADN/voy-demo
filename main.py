"""Look up graph evidence from the command line."""

import argparse
import json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    from src.agent.prompts import answer
    from src.agent.tools import lookup

    print(json.dumps(lookup(args.query), indent=2) if args.json else answer(args.query))


if __name__ == "__main__":
    main()
