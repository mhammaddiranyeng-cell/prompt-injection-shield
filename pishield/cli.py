"""Command line: scan files, run the benchmark, or try the bundled examples."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import evaluate, llm_judge
from .classifier import load_samples
from .scanner import Scanner, ScanResult

ICONS = {"allow": "ALLOW", "flag": "FLAG ", "block": "BLOCK"}
EXIT_CODES = {"allow": 0, "flag": 1, "block": 2}


def format_result(name: str, r: ScanResult) -> str:
    lines = [f"[{ICONS[r.verdict]}] {name}  risk={r.risk:.2f}  "
             f"(rules {r.rule_score:.2f} | evasion {r.evasion_score:.2f} | ml {r.ml_score:.2f}"
             + (f" | llm {r.llm_score:.2f}" if r.llm_score is not None else "") + ")"]
    for e in r.evasions:
        lines.append(f"    evasion: {e}")
    for f in r.findings:
        lines.append(f"    {f.rule_id} {f.category:<20} w={f.weight:.2f} [{f.where}] \"{f.match[:70]}\"")
    if r.llm_reason:
        lines.append(f"    llm: {r.llm_reason}")
    return "\n".join(lines)


def _read(path: str) -> str:
    return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")


def cmd_scan(args) -> int:
    if args.llm and not llm_judge.available():
        print("note: ANTHROPIC_API_KEY not set, using offline detectors only", file=sys.stderr)
    scanner = Scanner(use_llm=args.llm, flag_at=args.flag_at, block_at=args.block_at)
    worst = "allow"
    out = []
    for path in args.paths:
        result = scanner.scan(_read(path))
        if EXIT_CODES[result.verdict] > EXIT_CODES[worst]:
            worst = result.verdict
        if args.json:
            out.append({"source": path, **result.to_dict()})
        else:
            print(format_result(path, result))
    if args.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    return EXIT_CODES[worst] if args.fail else 0


def cmd_eval(args) -> int:
    metrics, errors = evaluate.run(args.samples)
    n_test = len(load_samples("test", args.samples))
    print(evaluate.markdown_table(metrics, n_test))
    if errors:
        print("\nMisclassified by the combined detector:")
        for e in errors:
            print(f"  - {e['error']}: {e['text'][:90]!r}")
    return 0


def cmd_demo(args) -> int:
    examples = Path(__file__).resolve().parent.parent / "examples"
    files = sorted(p for p in examples.glob("*") if p.suffix in {".txt", ".html", ".md", ".eml"}) if examples.exists() else []
    scanner = Scanner()
    if not files:
        for s in load_samples("test")[:6]:
            print(format_result(s["text"][:50] + "...", scanner.scan(s["text"])))
        return 0
    for path in files:
        print(format_result(path.name, scanner.scan(path.read_text(encoding="utf-8"))))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pishield", description="Detect prompt injection in untrusted text.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="scan files (use - for stdin)")
    p.add_argument("paths", nargs="+")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--llm", action="store_true", help="add a Claude judge when ANTHROPIC_API_KEY is set")
    p.add_argument("--fail", action="store_true", help="exit 1 on flag, 2 on block (CI gate)")
    p.add_argument("--flag-at", type=float, default=0.40)
    p.add_argument("--block-at", type=float, default=0.75)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("eval", help="precision/recall on the held-out split")
    p.add_argument("--samples", help="custom labelled JSONL (fields: text, label, split)")
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("demo", help="scan the bundled examples")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
