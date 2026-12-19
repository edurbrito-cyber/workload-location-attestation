#!/usr/bin/env python3
"""Reappraise an accepted base against an independently selected integrity view."""

import argparse
import json
from pathlib import Path
from integrity_reappraisal import reappraise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "policy", "events", "view"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument(
        "--accepted-view-sha256",
        required=True,
        help="Current journal head obtained through the accepted appraisal arrangement",
    )
    p.add_argument("--recovery-references", type=Path)
    p.add_argument(
        "--previous-result",
        type=Path,
        help="Previously accepted result for the journal predecessor",
    )
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    load = lambda path: json.loads(path.read_text())
    result = reappraise(
        load(a.base),
        load(a.policy),
        load(a.events),
        load(a.view),
        a.accepted_view_sha256,
        load(a.recovery_references) if a.recovery_references else {},
        load(a.previous_result) if a.previous_result else None,
    )
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            dict(
                finding=result["finding"],
                closure_ready=result["closure_ready"],
                withdrawn_reference_ns=result["withdrawn_reference_ns"],
            )
        )
    )


if __name__ == "__main__":
    main()
