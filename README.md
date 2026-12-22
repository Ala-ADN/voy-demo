# Voy

Voy connects MITRE ATLAS techniques, mitigations, and case studies with OWASP LLM risks in Neo4j. Ask questions in Google ADK Web and inspect the evidence in Neo4j Browser. The default setup runs without a Gemini key.

## Setup

You'll need Git, Python 3.13, uv, and Docker Compose v2. Run these commands from the repository root.

```sh
git submodule update --init --recursive
uv sync --locked
cp -n .env.example .env
```

Set `NEO4J_PASSWORD` in `.env` to a unique password of at least eight characters. Then start Neo4j and import the pinned data.

```sh
docker compose up -d --wait
uv run python scripts/apply_schema.py
uv run python scripts/run_ingest.py --include-case-studies
```

## Ask a question

```sh
PYTHONPATH=. uv run adk web agents
```

Open [ADK Web](http://127.0.0.1:8000), select **voy**, and ask “What mitigations apply to AML.T0051?” Try `LLM01` to see how reviewed OWASP mappings differ from search results.

## Inspect the graph

Open [Neo4j Browser](http://127.0.0.1:7474/browser/) and connect to `bolt://127.0.0.1:7687` as `neo4j` with your password. Run this query to see the six mitigations, three sub-techniques, and one case study linked to LLM Prompt Injection.

```cypher
MATCH p = (t:VoyLive:VoyTechnique {id: 'AML.T0051'})-[:MITIGATES|DEMONSTRATED_BY|SPECIALIZES]-()
RETURN p
```

## Useful commands

| Task | Command |
| --- | --- |
| Look up a technique | `uv run python main.py AML.T0051` |
| Inspect proposed mappings | `uv run python scripts/review.py list LLM01` |
| Check the active snapshot | `uv run python scripts/run_ingest.py --report` |
| Restore the previous snapshot | `uv run python scripts/run_ingest.py --rollback` |
| Run tests | `uv run pytest` |
| Stop Neo4j and keep the data | `docker compose down` |

For optional Gemini features, set `GOOGLE_API_KEY` in `.env`. Run `uv run python scripts/check_gemini.py` to test generation and embeddings with public samples. These requests may incur charges.
