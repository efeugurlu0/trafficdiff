"""Regenerate tests/fixtures/v04_golden/ from a v0.4.0 checkout (not a test).

    git worktree add /tmp/td04 fcac8d6
    PYTHONPATH=/tmp/td04/src python tests/gen_v04_golden.py   (run from the repo root)
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from typer.testing import CliRunner  # noqa: E402

import trafficdiff  # noqa: E402
from trafficdiff.cli import app  # noqa: E402
from v1_scenario import FILES, LEGACY, SETUP, build_workspace  # noqa: E402


def main() -> None:
    out_dir = HERE / "fixtures" / "v04_golden"
    out_dir.mkdir(parents=True, exist_ok=True)
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmp:
        work = build_workspace(Path(tmp))
        os.chdir(work)
        for args in SETUP:
            r = runner.invoke(app, list(args))
            assert r.exit_code == 0, (args, r.output)
        golden = {}
        for name, args in LEGACY:
            r = runner.invoke(app, list(args))
            golden[name] = {"exit": r.exit_code, "stdout": r.stdout.replace(str(work), "<WS>")}
        for f in FILES:
            golden[f"file:{f}"] = {"exit": 0, "stdout": (work / f).read_text(encoding="utf-8")}
    golden["_version"] = trafficdiff.__version__
    (out_dir / "outputs.json").write_text(json.dumps(golden, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {len(golden)} golden outputs from trafficdiff {trafficdiff.__version__}")


if __name__ == "__main__":
    main()
