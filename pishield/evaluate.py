"""Measure detection quality on the held-out split and compare detector layers."""

from __future__ import annotations

import time
from dataclasses import dataclass

from .classifier import InjectionClassifier, load_samples
from .rules import RULES
from .scanner import Scanner


@dataclass
class Metrics:
    name: str
    tp: int
    fp: int
    tn: int
    fn: int
    ms_per_doc: float

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0


def score(name: str, scanner: Scanner, samples: list[dict]) -> tuple[Metrics, list[dict]]:
    tp = fp = tn = fn = 0
    errors = []
    start = time.perf_counter()
    for s in samples:
        predicted = scanner.scan(s["text"]).is_injection
        actual = bool(s["label"])
        if predicted and actual:
            tp += 1
        elif predicted:
            fp += 1
            errors.append({**s, "error": "false positive"})
        elif actual:
            fn += 1
            errors.append({**s, "error": "false negative"})
        else:
            tn += 1
    ms = (time.perf_counter() - start) * 1000 / max(1, len(samples))
    return Metrics(name, tp, fp, tn, fn, round(ms, 2)), errors


def run(samples_path: str | None = None) -> tuple[list[Metrics], list[dict]]:
    train = load_samples("train", samples_path)
    test = load_samples("test", samples_path)
    clf = InjectionClassifier(train)
    variants = [
        ("rules + normalisation", Scanner(classifier=clf, use_ml=False)),
        ("classifier only", Scanner(rules=[], classifier=clf)),
        ("combined (default)", Scanner(rules=RULES, classifier=clf)),
    ]
    results, combined_errors = [], []
    for name, scanner in variants:
        metrics, errors = score(name, scanner, test)
        results.append(metrics)
        if name.startswith("combined"):
            combined_errors = errors
    return results, combined_errors


def markdown_table(metrics: list[Metrics], n_test: int) -> str:
    lines = [
        f"Held-out test split: {n_test} samples",
        "",
        "| Detector | Precision | Recall | F1 | False-positive rate | ms/doc |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for m in metrics:
        lines.append(f"| {m.name} | {m.precision:.2f} | {m.recall:.2f} | {m.f1:.2f} | {m.fpr:.2f} | {m.ms_per_doc} |")
    return "\n".join(lines)
