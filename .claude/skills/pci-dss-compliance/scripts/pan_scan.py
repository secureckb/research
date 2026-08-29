#!/usr/bin/env python3
"""Scan a source tree for stored account data — candidate PANs and sensitive
authentication data (SAD) — as evidence for PCI DSS v4.0.1 Requirements 3.2.1,
3.3.1, 6.5.5, and 12.10.7.

Findings are ALWAYS redacted: a matched card number is reported as its brand and
last four digits only, never in full. The scanner never writes matched values to
disk beyond the report you redirect it to.

This is a detection aid, not a data discovery product. It reads text files in a
working tree; it does not read databases, object storage, memory, or backups, and
a clean result is NOT evidence that account data is absent from the environment.

Examples:
    pan_scan.py .
    pan_scan.py src/ tests/ --format json
    pan_scan.py . --sad-only
    pan_scan.py . --fail-on live-pan      # non-zero exit for CI gating
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

# 13-19 digits, optionally separated by single spaces or hyphens, not glued to
# other digits on either side.
PAN_CANDIDATE = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")

BRANDS = [
    ("Visa", re.compile(r"^4[0-9]{12}(?:[0-9]{3})?(?:[0-9]{3})?$")),
    ("Mastercard", re.compile(r"^(?:5[1-5][0-9]{14}|2(?:2(?:2[1-9]|[3-9][0-9])|[3-6][0-9]{2}|7(?:[01][0-9]|20))[0-9]{12})$")),
    ("American Express", re.compile(r"^3[47][0-9]{13}$")),
    ("Discover", re.compile(r"^6(?:011[0-9]{12}|5[0-9]{14}|4[4-9][0-9]{13}|22(?:12[6-9]|1[3-9][0-9]|[2-8][0-9]{2}|9[01][0-9]|92[0-5])[0-9]{10})$")),
    ("JCB", re.compile(r"^(?:2131|1800|35[0-9]{3})[0-9]{11}$")),
    ("Diners Club", re.compile(r"^3(?:0[0-5]|[68][0-9])[0-9]{11}$")),
    ("UnionPay", re.compile(r"^62[0-9]{14,17}$")),
]

# Publicly published test card numbers. Their presence is not a live-PAN finding,
# but it is still worth listing: it confirms where card data flows through the code.
KNOWN_TEST_PANS = {
    "4111111111111111", "4012888888881881", "4222222222222", "4242424242424242",
    "4000056655665556", "4000000000000002", "4000002500003155", "4917610000000000",
    "5555555555554444", "5105105105105100", "5200828282828210", "5555444433331111",
    "2223003122003222", "2223000048400011",
    "378282246310005", "371449635398431", "378734493671000", "343434343434343",
    "6011111111111117", "6011000990139424", "6011000000000004",
    "3530111333300000", "3566002020360505",
    "30569309025904", "38520000023237", "36259600000004",
    "6200000000000005", "6212345678901232",
}

SAD_PATTERNS = [
    ("card verification code (3.3.1.2)",
     re.compile(r"(?i)(?<![a-z0-9_])(cvv2?|cvc2?|cav2|cid|card_?verification(_?(code|value))?|security_?code|card_?code)(?![a-z0-9])")),
    ("full track data (3.3.1.1)",
     re.compile(r"(?i)(?<![a-z0-9_])(track_?[12]|track_?data|full_?track|magstripe|magnetic_?stripe|equivalent_?chip)(?![a-z0-9])")),
    ("PIN / PIN block (3.3.1.3)",
     re.compile(r"(?i)(?<![a-z0-9_])(pin_?block|pinblock|encrypted_?pin|cardholder_?pin|pvv|pin_?verification)(?![a-z0-9])")),
    ("service code (SAD-adjacent)",
     re.compile(r"(?i)(?<![a-z0-9_])service_?code(?![a-z0-9])")),
    # Content-level detection: actual track payloads carry format sentinels, so they
    # are found regardless of how the surrounding variable happens to be named.
    ("track 1 data payload (3.3.1.1)",
     re.compile(r"%[Bb][0-9]{12,19}\^")),
    ("track 2 data payload (3.3.1.1)",
     re.compile(r"(?<![0-9]);?[0-9]{12,19}=[0-9]{8,30}\?")),
]

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "dist", "build", "target", ".next", ".nuxt", ".gradle", ".idea", ".terraform",
    "coverage", ".cache", "site-packages", ".claude",
}

SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp", ".pdf",
    ".zip", ".gz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".mov", ".avi",
    ".so", ".dylib", ".dll", ".exe", ".bin", ".class", ".pyc", ".o", ".a",
    ".lock", ".min.js", ".min.css", ".map", ".wasm",
}

# Lines whose surrounding context makes a digit run almost certainly not a PAN.
# Every alternative is word-bounded on both sides: an unanchored fragment silently
# suppresses real findings (\bport\b unanchored also matches inside "export").
# Keep this list conservative — for a compliance scanner a false negative costs far
# more than a false positive, and --include-noise disables suppression entirely.
NOISE_CONTEXT = re.compile(
    r"(?i)\b(sha[0-9]{0,3}|md5|sha1|checksum|digest|uuid|guid|nanos|epoch|"
    r"timestamp|isbn|imei|latitude|longitude|build_?id|commit_?(id|sha)?)\b"
)

TEST_PATH_HINT = re.compile(r"(?i)(^|[/_.-])(test|tests|spec|specs|fixture|fixtures|seed|seeds|mock|mocks|factory|factories|example|examples|sample|samples|demo)([/_.-]|$)")


def luhn_ok(digits: str) -> bool:
    total, alternate = 0, False
    for char in reversed(digits):
        value = ord(char) - 48
        if alternate:
            value *= 2
            if value > 9:
                value -= 9
        total += value
        alternate = not alternate
    return total % 10 == 0


def brand_of(digits: str) -> str | None:
    for name, pattern in BRANDS:
        if pattern.match(digits):
            return name
    return None


def redact(digits: str) -> str:
    return "*" * (len(digits) - 4) + digits[-4:]


def redact_indicator(text: str) -> str:
    """Mask any embedded long digit run before a matched string is reported.

    SAD content matches (track payloads) contain a PAN by construction, so the
    matched text itself must be redacted or the report leaks the very data the
    scan exists to find.
    """
    return re.sub(r"[0-9]{12,19}", lambda m: redact(m.group()), text)


def should_skip(path: Path, follow_symlinks: bool) -> bool:
    if not follow_symlinks and path.is_symlink():
        return True
    name = path.name.lower()
    if any(name.endswith(suffix) for suffix in SKIP_SUFFIXES):
        return True
    return False


def walk(roots: list[str], max_bytes: int, follow_symlinks: bool):
    for root in roots:
        root_path = Path(root)
        if root_path.is_file():
            if not should_skip(root_path, follow_symlinks):
                yield root_path
            continue
        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=follow_symlinks):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
            for filename in filenames:
                candidate = Path(dirpath) / filename
                if should_skip(candidate, follow_symlinks):
                    continue
                try:
                    if candidate.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                yield candidate


def scan_file(path: Path, want_pan: bool, want_sad: bool, skip_noise: bool) -> list[dict]:
    findings = []
    try:
        with path.open("r", encoding="utf-8", errors="strict") as fh:
            lines = fh.readlines()
    except (UnicodeDecodeError, OSError):
        return findings  # binary or unreadable

    in_test_path = bool(TEST_PATH_HINT.search(str(path)))

    for lineno, line in enumerate(lines, 1):
        if len(line) > 4000:
            line = line[:4000]

        if want_pan:
            noisy = skip_noise and NOISE_CONTEXT.search(line)
            for match in PAN_CANDIDATE.finditer(line):
                digits = re.sub(r"[ -]", "", match.group())
                if not (13 <= len(digits) <= 19) or not luhn_ok(digits):
                    continue
                brand = brand_of(digits)
                if brand is None:
                    continue  # Luhn-valid but no recognised payment-card IIN range
                if noisy:
                    continue
                known_test = digits in KNOWN_TEST_PANS
                if known_test:
                    severity, kind = "informational", "test-pan"
                elif in_test_path:
                    # Live-looking PAN inside test/fixture material — Requirement 6.5.5.
                    severity, kind = "critical", "live-pan-in-test-data"
                else:
                    severity, kind = "high", "live-pan"
                findings.append({
                    "kind": kind,
                    "severity": severity,
                    "requirements": (["6.5.5", "3.2.1"] if kind == "live-pan-in-test-data"
                                     else ["3.2.1", "3.5.1", "12.10.7"] if kind == "live-pan"
                                     else ["6.5.5"]),
                    "file": str(path),
                    "line": lineno,
                    "brand": brand,
                    "redacted": redact(digits),
                    "length": len(digits),
                    "note": ("publicly published test card number" if known_test
                             else "Luhn-valid card number in test/fixture path" if in_test_path
                             else "Luhn-valid card number in application source"),
                })

        if want_sad:
            for description, pattern in SAD_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                findings.append({
                    "kind": "sad-indicator",
                    "severity": "high",
                    "requirements": [description.rsplit("(", 1)[-1].rstrip(")")],
                    "file": str(path),
                    "line": lineno,
                    "indicator": redact_indicator(match.group()),
                    "description": description.rsplit(" (", 1)[0],
                    "note": "identifier suggests sensitive authentication data may be handled or stored; "
                            "confirm it is never persisted after authorization",
                })
    return findings


SEVERITY_ORDER = {"critical": 0, "high": 1, "informational": 2}


def render_text(findings: list[dict], scanned: int) -> str:
    if not findings:
        return (f"Scanned {scanned} file(s). No candidate PANs or SAD indicators found.\n\n"
                "This does not establish compliance with Requirements 3.2.1, 3.3.1, or 6.5.5. "
                "The scanner reads text files in a working tree only — databases, object storage, "
                "logs, backups, and memory are out of its reach.")
    out = [f"Scanned {scanned} file(s). {len(findings)} finding(s).", ""]
    ordered = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["file"], f["line"]))
    for finding in ordered:
        reqs = ", ".join(finding["requirements"])
        head = f"[{finding['severity'].upper()}] {finding['file']}:{finding['line']}  (Req {reqs})"
        out.append(head)
        if finding["kind"] == "sad-indicator":
            out.append(f"    {finding['description']} — matched identifier: {finding['indicator']}")
        else:
            out.append(f"    {finding['brand']} {finding['redacted']} ({finding['length']} digits)")
        out.append(f"    {finding['note']}")
        out.append("")
    counts: dict = {}
    for finding in findings:
        counts[finding["kind"]] = counts.get(finding["kind"], 0) + 1
    out.append("Summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    out.append("")
    out.append("Card numbers are shown redacted to the last four digits by design. "
               "Every finding needs human confirmation before it is treated as a compliance gap; "
               "conversely, a clean scan is not evidence of compliance.")
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="pan_scan.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="*", default=["."], help="files or directories to scan (default: .)")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--pan-only", action="store_true", help="skip SAD identifier detection")
    parser.add_argument("--sad-only", action="store_true", help="skip card number detection")
    parser.add_argument("--include-noise", action="store_true",
                        help="do not suppress digit runs on lines that look like hashes, IDs, or timestamps")
    parser.add_argument("--max-file-bytes", type=int, default=2_000_000,
                        help="skip files larger than this (default: 2000000)")
    parser.add_argument("--follow-symlinks", action="store_true")
    parser.add_argument("--fail-on", choices=["none", "any", "live-pan"], default="none",
                        help="exit non-zero when findings of this class are present (for CI gating)")
    args = parser.parse_args()

    if args.pan_only and args.sad_only:
        parser.error("--pan-only and --sad-only are mutually exclusive")

    want_pan = not args.sad_only
    want_sad = not args.pan_only

    findings, scanned = [], 0
    for path in walk(args.paths or ["."], args.max_file_bytes, args.follow_symlinks):
        scanned += 1
        findings.extend(scan_file(path, want_pan, want_sad, skip_noise=not args.include_noise))

    if args.format == "json":
        print(json.dumps({"scanned_files": scanned, "findings": findings}, indent=2))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "any" and findings:
        return 2
    if args.fail_on == "live-pan" and any(
        f["kind"] in ("live-pan", "live-pan-in-test-data") for f in findings
    ):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
