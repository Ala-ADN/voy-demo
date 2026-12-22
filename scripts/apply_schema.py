"""Install constraints and indexes without changing any existing data."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.config import connect
from src.graph.schema import apply_schema

if __name__ == "__main__":
    with connect() as driver:
        apply_schema(driver)
    print("Voy schema ready")
