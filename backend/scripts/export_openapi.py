"""Export canonical LF-encoded OpenAPI 3.1 contract for tenacity-pi-edge-resilience."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from pi_edge_resilience.api import create_app  # noqa: E402


def main() -> int:
    app = create_app()
    schema = app.openapi()
    out_path = BACKEND_DIR / "docs" / "openapi.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(schema, indent=2) + "\n").encode("utf-8")
    out_path.write_bytes(raw)
    print(f"Exported {len(raw)} bytes to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
