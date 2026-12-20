"""Small learned detector: TF-IDF (word + character n-grams) and logistic regression.

Rules catch known phrasings; the classifier generalises to paraphrases the
rules miss. It trains in well under a second on the bundled labelled samples,
so there are no model weights to download.
"""

from __future__ import annotations

import json
import inspect
from functools import lru_cache
from importlib import resources
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline


def load_samples(split: str | None = None, path: str | Path | None = None) -> list[dict]:
    """Load labelled samples (``split`` = "train", "test" or None for all)."""
    if path is None:
        raw = resources.files("pishield.data").joinpath("samples.jsonl").read_text(encoding="utf-8")
    else:
        raw = Path(path).read_text(encoding="utf-8")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    return [r for r in rows if split is None or r.get("split") == split]


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, sublinear_tf=True, min_df=1)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True, sublinear_tf=True)),
    ])
    # scikit-learn 1.10 renamed C to alpha (= 1 / C); support both.
    strength = {"alpha": 1 / 8.0} if "alpha" in inspect.signature(LogisticRegression).parameters else {"C": 8.0}
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=2000, **strength)),
    ])


class InjectionClassifier:
    def __init__(self, samples: list[dict] | None = None):
        samples = samples if samples is not None else load_samples("train")
        if len({s["label"] for s in samples}) < 2:
            raise ValueError("need both benign (0) and injection (1) samples to train")
        self.pipeline = build_pipeline()
        self.pipeline.fit([s["text"] for s in samples], [int(s["label"]) for s in samples])

    def predict_proba(self, text: str) -> float:
        """Probability that ``text`` contains a prompt injection."""
        return float(self.pipeline.predict_proba([text])[0][1])


@lru_cache(maxsize=1)
def default_classifier() -> InjectionClassifier:
    return InjectionClassifier()
