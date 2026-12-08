# Copyright 2026 kosa8
# SPDX-License-Identifier: Apache-2.0
"""Command line: pqcscan [PATH ...] [--json] [--sarif FILE] [--fail-on LEVEL] [--quiet]."""
import argparse
import json
import os
import sys

from . import __version__
from . import rules as R
from .scanner import scan, DEFAULT_MAX_BYTES

INFO_URI = "https://github.com/kosa8ai/pqcscan"
GUIDE_URI = "https://docs.kosa8.com/guides/post-quantum-migration/"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
FAIL_LEVELS = ("any", "vulnerable", "high", "medium", "low", "info", "none", "never")
JSON_SCHEMA = "kosa8.pqcscan.v1"
CLOUD_URI = "https://kosa8.com/cloud"
REVIEW_URI = "https://kosa8.com/post-quantum-migration"


def to_json(results):
    return {
        "schema": JSON_SCHEMA, "tool": "pqcscan", "version": __version__,
        "scans": [{"root": r.root, "summary": r.summary(), "findings": [f.as_dict() for f in r.findings]} for r in results],
    }


def to_sarif(results):
    used = {}
    out = []
    for r in results:
        for f in r.findings:
            used.setdefault(f.rule_id, f)
            out.append({
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": "%s (%s): %s %s" % (f.algorithm, f.category, f.why, f.hint)},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file.replace(os.sep, "/")},
                    "region": {"startLine": max(1, f.line)},
                }}],
                "properties": {"algorithm": f.algorithm, "category": f.category, "severity": f.severity, "lines": f.lines},
            })
    sarif_rules = [{
        "id": rid,
        "name": rid,
        "shortDescription": {"text": "%s: %s" % (f.algorithm, f.why)},
        "help": {"text": f.hint},
        "helpUri": GUIDE_URI,
        "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
        "properties": {"tags": ["security", "cryptography", "post-quantum", f.category]},
    } for rid, f in sorted(used.items())]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "pqcscan", "version": __version__, "informationUri": INFO_URI, "rules": sarif_rules}},
                  "results": out}],
    }


def _color(enabled):
    if not enabled:
        return lambda s, c: s
    codes = {"high": "31", "medium": "33", "low": "36", "info": "32", "dim": "2", "bold": "1"}
    return lambda s, c: "\033[%sm%s\033[0m" % (codes[c], s)


def to_table(results, stream, color):
    c = _color(color)
    for r in results:
        s = r.summary()
        if not r.findings:
            stream.write("No quantum-vulnerable or post-quantum crypto found in %d files.\n" % s["files_scanned"])
            continue
        loc_w = min(48, max(len("%s:%d" % (f.file, f.line)) for f in r.findings))
        alg_w = min(22, max(len(f.algorithm) for f in r.findings))
        stream.write(c("%-6s  %-*s  %-*s  %-10s  %s\n" % ("SEV", loc_w, "LOCATION", alg_w, "ALGORITHM", "CATEGORY", "WHY"), "bold"))
        for f in r.findings:
            loc = "%s:%d" % (f.file, f.line)
            if len(loc) > loc_w:
                loc = "…" + loc[-(loc_w - 1):]
            stream.write("%s  %-*s  %-*s  %-10s  %s\n" % (
                c("%-6s" % f.severity, f.severity), loc_w, loc, alg_w, f.algorithm[:alg_w], f.category,
                f.why + (c(" (+%d more)" % (f.count - 1), "dim") if f.count > 1 else "")))
        sev = s["vulnerable_by_severity"]
        cat = s["by_category"]
        stream.write("\n%d files scanned. %d quantum-vulnerable (%s), %d post-quantum or hybrid, %d to review.\n" % (
            s["files_scanned"], cat.get(R.VULNERABLE, 0),
            ", ".join("%d %s" % (sev[k], k) for k in R.SEVERITIES if sev.get(k)) or "none",
            cat.get(R.PQ, 0) + cat.get(R.HYBRID, 0), cat.get(R.UNKNOWN, 0)))
        hints = []
        for f in r.findings:
            if f.category == R.VULNERABLE and f.hint not in hints:
                hints.append(f.hint)
        if hints:
            stream.write(c("\nWhat to do:\n", "bold"))
            for h in hints[:4]:
                stream.write("  - %s\n" % h)
        stream.write(c("Migration guide: %s\n" % GUIDE_URI, "dim"))


def digest(results):
    """Totals across all scans: quantum-vulnerable findings by algorithm, files affected, ML-KEM / ML-DSA seen."""
    by_alg, files, pq = {}, set(), {"ML-KEM": set(), "ML-DSA": set()}
    vulnerable = 0
    for r in results:
        for f in r.findings:
            key = (r.root, f.file)
            if f.category == R.VULNERABLE:
                vulnerable += 1
                by_alg[f.algorithm] = by_alg.get(f.algorithm, 0) + 1
                files.add(key)
            elif f.category in (R.PQ, R.HYBRID):
                alg = f.algorithm.upper()
                if "ML-KEM" in alg or f.category == R.HYBRID:
                    pq["ML-KEM"].add(key)
                if "ML-DSA" in alg:
                    pq["ML-DSA"].add(key)
    return {
        "vulnerable": vulnerable,
        "by_algorithm": sorted(by_alg.items(), key=lambda kv: (-kv[1], kv[0])),
        "files_affected": len(files),
        "files_scanned": sum(r.files_scanned for r in results),
        "pq_files": {k: len(v) for k, v in pq.items()},
    }


def _pq_line(d):
    found = ["%s in %d file%s" % (k, n, "" if n == 1 else "s") for k, n in d["pq_files"].items() if n]
    return ", ".join(found) if found else "no ML-KEM or ML-DSA found"


def to_summary(results, stream, color):
    """Short wrap-up after the table, with two next steps. Only shown on a terminal."""
    c = _color(color)
    d = digest(results)
    stream.write(c("\nSummary\n", "bold"))
    if d["vulnerable"]:
        algs = ", ".join("%s %d" % kv for kv in d["by_algorithm"][:6])
        more = len(d["by_algorithm"]) - 6
        if more > 0:
            algs += ", +%d more algorithms" % more
        stream.write("  %d quantum-vulnerable finding%s in %d file%s: %s\n" % (
            d["vulnerable"], "" if d["vulnerable"] == 1 else "s",
            d["files_affected"], "" if d["files_affected"] == 1 else "s", algs))
    else:
        stream.write("  No quantum-vulnerable findings.\n")
    stream.write("  Post-quantum: %s\n" % _pq_line(d))
    stream.write(c("\nNext steps\n", "bold"))
    stream.write("  - Get a signed report on kosa8 Cloud: kosa8 cloud pqc scan owner/repo  (%s)\n" % CLOUD_URI)
    stream.write("  - Book a post-quantum readiness review: %s\n" % REVIEW_URI)
    stream.write(c("  (hide this with --quiet)\n", "dim"))


def to_step_summary(results, stream, fail_on, failed):
    """Markdown for $GITHUB_STEP_SUMMARY."""
    d = digest(results)
    stream.write("## pqcscan: post-quantum crypto scan\n\n")
    stream.write("%d files scanned. **%d quantum-vulnerable finding%s** in %d file%s. Post-quantum: %s.\n\n" % (
        d["files_scanned"], d["vulnerable"], "" if d["vulnerable"] == 1 else "s",
        d["files_affected"], "" if d["files_affected"] == 1 else "s", _pq_line(d)))
    if d["by_algorithm"]:
        stream.write("| Algorithm | Findings |\n|---|---:|\n")
        for alg, n in d["by_algorithm"]:
            stream.write("| %s | %d |\n" % (alg.replace("|", "\\|"), n))
        stream.write("\n")
    rows = [(r, f) for r in results for f in r.findings if f.category == R.VULNERABLE]
    if rows:
        stream.write("<details><summary>Findings</summary>\n\n| Severity | Location | Algorithm |\n|---|---|---|\n")
        for _, f in rows[:50]:
            stream.write("| %s | `%s:%d` | %s |\n" % (f.severity, f.file.replace("|", "\\|"), f.line, f.algorithm.replace("|", "\\|")))
        if len(rows) > 50:
            stream.write("\n%d more in the SARIF or JSON output.\n" % (len(rows) - 50))
        stream.write("\n</details>\n\n")
    if fail_on not in ("never", "none"):
        stream.write("fail-on `%s`: %s\n\n" % (fail_on, "**failed**" if failed else "passed"))
    stream.write("Next steps: a signed report on [kosa8 Cloud](%s) (`kosa8 cloud pqc scan owner/repo`), "
                 "or a [post-quantum readiness review](%s).\n" % (CLOUD_URI, REVIEW_URI))


def should_fail(results, level):
    """any: a quantum-vulnerable or to-review finding. vulnerable: a quantum-vulnerable finding.
    high/medium/low/info: a quantum-vulnerable finding at that severity or above. none/never: never."""
    if level in ("never", "none"):
        return False
    if level == "any":
        return any(f.category in (R.VULNERABLE, R.UNKNOWN) for r in results for f in r.findings)
    if level == "vulnerable":
        level = "info"
    limit = R.SEVERITIES.index(level)
    return any(f.category == R.VULNERABLE and R.SEVERITIES.index(f.severity) <= limit for r in results for f in r.findings)


def main(argv=None):
    p = argparse.ArgumentParser(prog="pqcscan", description="Find quantum-vulnerable cryptography (RSA, ECDSA, ECDH, EdDSA, DH, DSA, X25519) and post-quantum use (ML-KEM, ML-DSA, SLH-DSA, hybrids) in source code, configs, keys and dependency manifests.")
    p.add_argument("paths", nargs="*", default=["."], help="files or directories to scan (default: .)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0 to FILE ('-' for stdout)")
    p.add_argument("--fail-on", choices=FAIL_LEVELS, default="never", metavar="LEVEL",
                   help="exit 1 when: any (a quantum-vulnerable or to-review finding), vulnerable (a quantum-vulnerable "
                        "finding), high|medium|low|info (a quantum-vulnerable finding at that severity or above), "
                        "none|never (never; the default)")
    p.add_argument("-q", "--quiet", action="store_true", help="leave out the summary and next steps after the table")
    p.add_argument("--no-step-summary", action="store_true", help="do not write to $GITHUB_STEP_SUMMARY")
    p.add_argument("--skip-tests", action="store_true", help="skip test files and test/fixture directories")
    p.add_argument("--no-pq", action="store_true", help="report quantum-vulnerable findings only")
    p.add_argument("--no-gitignore", action="store_true", help="do not apply .gitignore")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching GLOB (repeatable)")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="skip files larger than this (default: 1 MiB)")
    p.add_argument("--no-color", action="store_true", help="plain text output")
    p.add_argument("--version", action="version", version="pqcscan " + __version__)
    a = p.parse_args(argv)

    results = []
    for path in a.paths:
        if not os.path.exists(path):
            p.error("no such file or directory: %s" % path)
        results.append(scan(path, skip_tests=a.skip_tests, max_bytes=a.max_bytes, include_pq=not a.no_pq,
                            use_gitignore=not a.no_gitignore, exclude=a.exclude))

    if a.sarif:
        doc = json.dumps(to_sarif(results), indent=2)
        if a.sarif == "-":
            sys.stdout.write(doc + "\n")
        else:
            with open(a.sarif, "w") as f:
                f.write(doc + "\n")
    failed = should_fail(results, a.fail_on)
    if a.json:
        sys.stdout.write(json.dumps(to_json(results), indent=2) + "\n")
    elif a.sarif != "-":
        tty = sys.stdout.isatty()
        color = not a.no_color and tty and not os.environ.get("NO_COLOR")
        to_table(results, sys.stdout, color=color)
        if tty and not a.quiet:
            to_summary(results, sys.stdout, color=color)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary and not a.no_step_summary:
        try:
            with open(step_summary, "a") as f:
                to_step_summary(results, f, a.fail_on, failed)
        except OSError as e:
            sys.stderr.write("pqcscan: could not write the step summary: %s\n" % e)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
