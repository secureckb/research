#!/usr/bin/env python3
"""Query the PCI DSS v4.0.1 requirement catalog.

The catalog holds abbreviated paraphrases for triage and evidence-gathering, not the
normative requirement text. Read the official standard before drawing a conclusion.

Examples:
    pci_query.py show 8.4.2
    pci_query.py list --req 6 --future-dated
    pci_query.py search "payment page script"
    pci_query.py list --evidence-type technical --format checklist
    pci_query.py signals --req 3
    pci_query.py stats
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "references" / "requirements-4_0_1.json"


def load() -> dict:
    try:
        with CATALOG.open(encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        sys.exit(f"catalog not found: {CATALOG}")
    except json.JSONDecodeError as exc:
        sys.exit(f"catalog is not valid JSON ({CATALOG}): {exc}")


def id_sort_key(control_id: str):
    """Sort 1.2 before 1.10, and put appendix entries (A1, A2, A3) last."""
    parts = []
    for part in str(control_id).split("."):
        if part.isdigit():
            parts.append((0, int(part), ""))
        else:
            parts.append((1, 0, part))
    return parts


def matches(control: dict, args) -> bool:
    if args.req and str(control["req"]).lower() != str(args.req).lower():
        return False
    if args.future_dated and not control.get("future_dated"):
        return False
    if args.evidence_type and control.get("evidence_type") != args.evidence_type:
        return False
    if args.applies_to and control.get("applies_to") != args.applies_to:
        return False
    if args.has_signals and not control.get("signals"):
        return False
    if args.search:
        haystack = " ".join(
            [
                control["id"],
                control.get("title", ""),
                control.get("summary", ""),
                " ".join(control.get("keywords", [])),
                " ".join(control.get("evidence", [])),
            ]
        ).lower()
        for term in args.search:
            if term.lower() not in haystack:
                return False
    return True


def select(catalog: dict, args) -> list:
    controls = [c for c in catalog["controls"] if matches(c, args)]
    return sorted(controls, key=lambda c: id_sort_key(c["id"]))


def label(control: dict) -> str:
    tags = []
    if control.get("future_dated"):
        tags.append(f"future-dated, in force {control.get('effective', '2025-03-31')}")
    if control.get("applies_to") not in (None, "all"):
        tags.append(control["applies_to"].replace("_", " "))
    tags.append(control.get("evidence_type", "?"))
    return ", ".join(tags)


def render_text(controls: list, verbose: bool) -> str:
    out = []
    for c in controls:
        out.append(f"{c['id']}  [{label(c)}]")
        out.append(f"    {c['title']}")
        if verbose:
            out.append(f"    {c['summary']}")
            for item in c.get("evidence", []):
                out.append(f"      evidence: {item}")
            for pattern in c.get("signals", {}).get("search", []):
                out.append(f"      grep: {pattern}")
            for glob in c.get("signals", {}).get("files", []):
                out.append(f"      files: {glob}")
        out.append("")
    return "\n".join(out).rstrip()


def render_checklist(controls: list) -> str:
    out = [
        "| Req | Control | Evidence type | Status | Notes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for c in controls:
        flag = " **(future-dated)**" if c.get("future_dated") else ""
        title = c["title"].replace("|", "\\|")
        out.append(
            f"| {c['req']} | **{c['id']}** {title}{flag} | {c.get('evidence_type', '?')} "
            f"| _not assessed_ | |"
        )
    return "\n".join(out)


def render_signals(controls: list) -> str:
    """Emit ready-to-run ripgrep commands for the controls that carry detection signals."""
    out = []
    for c in controls:
        signals = c.get("signals")
        if not signals:
            continue
        out.append(f"# {c['id']} — {c['title']}")
        globs = signals.get("files", ["*"])
        glob_args = " ".join(f"--glob '{g}'" for g in globs if g != "*")
        for pattern in signals.get("search", []):
            escaped = pattern.replace("'", "'\\''")
            out.append(f"rg -n --hidden -i {glob_args} -e '{escaped}' .".replace("  ", " "))
        if not signals.get("search"):
            for glob in globs:
                out.append(f"rg --files --hidden --glob '{glob}' .")
        out.append("")
    return "\n".join(out).rstrip() or "# no detection signals for the selected controls"


def cmd_show(catalog: dict, args) -> int:
    wanted = {c.lower() for c in args.ids}
    found = [c for c in catalog["controls"] if c["id"].lower() in wanted]
    missing = wanted - {c["id"].lower() for c in found}
    if not found:
        # Fall back to prefix match so `show 8.4` surfaces 8.4.1, 8.4.2, ...
        for c in catalog["controls"]:
            if any(c["id"].lower().startswith(w + ".") for w in wanted):
                found.append(c)
    if not found:
        print(f"no control matched: {', '.join(sorted(missing))}", file=sys.stderr)
        return 1
    found.sort(key=lambda c: id_sort_key(c["id"]))
    if args.format == "json":
        print(json.dumps(found, indent=2))
        return 0
    for c in found:
        print(f"{c['id']} — {c['title']}")
        print(f"  Principal requirement : {c['req']}")
        print(f"  Applies to            : {c.get('applies_to', 'all')}")
        print(f"  Evidence type         : {c.get('evidence_type', '?')}")
        if c.get("future_dated"):
            print(f"  Future-dated          : yes, in force since {c.get('effective', '2025-03-31')}")
        print(f"  Summary               : {c['summary']}")
        if c.get("evidence"):
            print("  What to look for:")
            for item in c["evidence"]:
                print(f"    - {item}")
        if c.get("signals", {}).get("search"):
            print("  Detection patterns:")
            for pattern in c["signals"]["search"]:
                print(f"    - {pattern}")
        if c.get("signals", {}).get("files"):
            print(f"  File globs            : {', '.join(c['signals']['files'])}")
        print()
    print(catalog["notice"])
    return 0


def cmd_list(catalog: dict, args) -> int:
    controls = select(catalog, args)
    if not controls:
        print("no controls matched the filters", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(controls, indent=2))
    elif args.format == "checklist":
        print(render_checklist(controls))
    elif args.format == "signals":
        print(render_signals(controls))
    else:
        print(render_text(controls, verbose=args.verbose))
        print(f"\n{len(controls)} control(s). {catalog['notice']}")
    return 0


def cmd_stats(catalog: dict, args) -> int:
    controls = catalog["controls"]
    by_req: dict = {}
    for c in controls:
        by_req.setdefault(str(c["req"]), []).append(c)
    print(f"{catalog['standard']} v{catalog['version']} — {len(controls)} catalogued controls")
    print(catalog["status_note"])
    print()
    print(f"{'Req':<5}{'Total':>7}{'Future-dated':>14}{'Technical':>11}{'Mixed':>7}{'Manual':>8}")
    for req in sorted(by_req, key=id_sort_key):
        group = by_req[req]
        print(
            f"{req:<5}{len(group):>7}"
            f"{sum(1 for c in group if c.get('future_dated')):>14}"
            f"{sum(1 for c in group if c.get('evidence_type') == 'technical'):>11}"
            f"{sum(1 for c in group if c.get('evidence_type') == 'mixed'):>7}"
            f"{sum(1 for c in group if c.get('evidence_type') in ('manual', 'physical')):>8}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pci_query.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_filters(p):
        p.add_argument("--req", help="principal requirement number, e.g. 6 or A1")
        p.add_argument("--future-dated", action="store_true",
                       help="only requirements that were future-dated (all now in force)")
        p.add_argument("--evidence-type", choices=["technical", "mixed", "manual", "physical"],
                       help="filter by how the control can be evidenced")
        p.add_argument("--applies-to", help="e.g. all, service_providers, issuers")
        p.add_argument("--has-signals", action="store_true",
                       help="only controls carrying automated detection patterns")
        p.add_argument("--search", nargs="+", metavar="TERM",
                       help="all terms must appear in id, title, summary, keywords, or evidence")

    p_show = sub.add_parser("show", help="print full detail for one or more control IDs")
    p_show.add_argument("ids", nargs="+", help="control IDs, e.g. 3.4.1 8.4.2")
    p_show.add_argument("--format", choices=["text", "json"], default="text")
    p_show.set_defaults(func=cmd_show)

    p_list = sub.add_parser("list", help="list controls matching filters")
    add_filters(p_list)
    p_list.add_argument("--format", choices=["text", "json", "checklist", "signals"], default="text")
    p_list.add_argument("-v", "--verbose", action="store_true", help="include summary and evidence")
    p_list.set_defaults(func=cmd_list)

    p_search = sub.add_parser("search", help="shorthand for `list --search ... --verbose`")
    p_search.add_argument("search", nargs="+", metavar="TERM")
    p_search.add_argument("--format", choices=["text", "json", "checklist", "signals"], default="text")
    p_search.set_defaults(func=cmd_list, req=None, future_dated=False, evidence_type=None,
                          applies_to=None, has_signals=False, verbose=True)

    p_signals = sub.add_parser("signals", help="emit ripgrep commands for automated evidence gathering")
    add_filters(p_signals)
    p_signals.set_defaults(func=cmd_list, format="signals", verbose=False, has_signals=True)

    p_stats = sub.add_parser("stats", help="coverage summary of the catalog")
    p_stats.set_defaults(func=cmd_stats)

    return parser


def main() -> int:
    args = build_parser().parse_args()
    return args.func(load(), args)


if __name__ == "__main__":
    sys.exit(main())
