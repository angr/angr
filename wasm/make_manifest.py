from __future__ import annotations

import argparse
import json
from pathlib import Path

REQUIRED_DISTRIBUTIONS = (
    "z3_solver",
    "capstone",
    "pydemumble",
    "pypcode",
    "pyvex",
    "archinfo",
    "cle",
    "mulpyplexer",
    "arpy",
    "angr",
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the manifest that worker.mjs installs angr from")
    parser.add_argument("pyodide_version")
    args = parser.parse_args()

    wasm_dir = Path(__file__).resolve().parent
    dist_dir = wasm_dir / "dist"
    packages: list[str] = []

    for distribution in REQUIRED_DISTRIBUTIONS:
        matches = list(dist_dir.glob(f"{distribution}-*.whl"))
        if len(matches) != 1:
            raise SystemExit(f"Expected one {distribution} wheel in {dist_dir}, found {len(matches)}")
        packages.append(f"./dist/{matches[0].name}")

    manifest = {
        "pyodideIndexURL": f"https://cdn.jsdelivr.net/pyodide/v{args.pyodide_version}/full/",
        "packages": packages,
    }
    (wasm_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
