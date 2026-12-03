"""python -m phishscan EMAIL.eml [...] [--json report.json] [--iocs iocs.json]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import analyze_file


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishscan", description="Triage reported phishing emails (.eml).")
    p.add_argument("emails", nargs="+", help=".eml files or folders")
    p.add_argument("--json", help="write full reports as JSON")
    p.add_argument("--iocs", help="write indicators in ioc-hunter format (enrich / hunt them next)")
    args = p.parse_args(argv)

    files = []
    for e in map(Path, args.emails):
        files += sorted(e.glob("*.eml")) if e.is_dir() else [e]
    reports = [analyze_file(str(f)) for f in files]

    for r in reports:
        print(f"\n{Path(r.file).name}: {r.verdict} (score {r.score})")
        print(f"  From: {r.sender}   Subject: {r.subject}")
        print(f"  SPF={r.auth['spf']} DKIM={r.auth['dkim']} DMARC={r.auth['dmarc']}   "
              f"origin IP: {r.origin_ip or '-'}   hops: {len(r.hops)}")
        for f in r.findings:
            print(f"  +{f.points:<3} {f.check}: {f.detail}")
        for a in r.attachments:
            print(f"  attachment: {a['filename']} ({a['size']} bytes) sha256 {a['sha256']}")

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps([r.to_dict() for r in reports], indent=2), encoding="utf-8")
        print(f"\nwritten: {args.json}")
    if args.iocs:
        seen, iocs = set(), []
        for r in reports:
            if r.verdict == "LOW RISK":
                continue
            for i in r.iocs():
                if (i["type"], i["value"]) not in seen:
                    seen.add((i["type"], i["value"]))
                    iocs.append({**i, "sources": [Path(r.file).name]})
        Path(args.iocs).parent.mkdir(parents=True, exist_ok=True)
        Path(args.iocs).write_text(json.dumps(iocs, indent=2), encoding="utf-8")
        print(f"written: {args.iocs} ({len(iocs)} indicators from non-low-risk emails)")
    return 2 if any(r.verdict == "PHISHING" for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
