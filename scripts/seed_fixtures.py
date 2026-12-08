#!/usr/bin/env python3
"""Load every vendor's sample configs into the local database for development.

Usage: python scripts/seed_fixtures.py   (or: make seed)
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from api.storage import init_db, save_session  # noqa: E402
from core.analysis.engine import AnalysisEngine  # noqa: E402
from core.normalizer import normalize  # noqa: E402
from parsers import auto_detect_vendor, get_parser  # noqa: E402


def main() -> None:
    init_db()
    engine = AnalysisEngine()
    fixtures = sorted(ROOT.glob("parsers/*/tests/fixtures/config-*"))

    for path in fixtures:
        raw = path.read_bytes()
        vendor = auto_detect_vendor(raw)
        if vendor is None:
            print(f"skip   {path.relative_to(ROOT)} (vendor not detected)")
            continue
        parser = get_parser(vendor)
        session = normalize(
            vendor,
            parser.normalize(parser.parse(raw)),
            source_filename=path.name,
            source_content=raw,
        )
        result = engine.analyze(session)

        session_dict = session.model_dump(mode="json")
        session_dict["health_score"] = result.health_score
        session_dict["finding_counts"] = result.finding_counts
        findings = [f.model_dump(mode="json") for f in result.findings]

        save_session(session_dict, findings, raw, path.name)
        print(
            f"loaded {path.relative_to(ROOT)}: {vendor}, {session.rule_count} rules, "
            f"health {result.health_score}"
        )


if __name__ == "__main__":
    main()
