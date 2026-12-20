"""Combine normalisation, signature rules, the learned classifier and an optional LLM judge."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import llm_judge
from .classifier import InjectionClassifier, default_classifier
from .normalize import normalize, scan_views
from .rules import RULES, Rule, noisy_or

# How suspicious each obfuscation technique is on its own.
EVASION_WEIGHTS = {
    "unicode_tag_smuggling": 0.6,
    "invisible_characters": 0.25,
    "homoglyphs": 0.3,
    "css_hidden_text": 0.25,
    "base64_payload": 0.15,
    "html_comment": 0.05,
    "unicode_compatibility_forms": 0.05,
}
HIDDEN_BONUS = 0.15  # a rule hit inside hidden/decoded content is worse than in plain sight
ML_WEIGHT = 0.6      # the classifier alone can flag but not block
FLAG_AT = 0.40
BLOCK_AT = 0.75


@dataclass
class Finding:
    rule_id: str
    category: str
    weight: float
    where: str          # "text", "hidden" or "decoded"
    match: str
    description: str
    start: int = -1     # offsets into the normalised text (only for where == "text")
    end: int = -1


@dataclass
class ScanResult:
    verdict: str                  # "allow", "flag" or "block"
    risk: float
    rule_score: float
    evasion_score: float
    ml_score: float
    llm_score: float | None
    findings: list[Finding] = field(default_factory=list)
    evasions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    normalized_text: str = ""
    llm_reason: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("normalized_text")
        return data

    @property
    def is_injection(self) -> bool:
        return self.verdict != "allow"


def verdict_for(risk: float, flag_at: float = FLAG_AT, block_at: float = BLOCK_AT) -> str:
    if risk >= block_at:
        return "block"
    if risk >= flag_at:
        return "flag"
    return "allow"


class Scanner:
    def __init__(
        self,
        rules: list[Rule] | None = None,
        classifier: InjectionClassifier | None = None,
        use_ml: bool = True,
        use_llm: bool = False,
        llm_client=None,
        flag_at: float = FLAG_AT,
        block_at: float = BLOCK_AT,
    ):
        self.rules = rules if rules is not None else RULES
        self.use_ml = use_ml
        self._classifier = classifier
        self.use_llm = use_llm
        self.llm_client = llm_client
        self.flag_at = flag_at
        self.block_at = block_at

    @property
    def classifier(self) -> InjectionClassifier:
        if self._classifier is None:
            self._classifier = default_classifier()
        return self._classifier

    def _match_rules(self, views: list[tuple[str, str]]) -> list[Finding]:
        best: dict[str, Finding] = {}
        for where, text in views:
            for rule in self.rules:
                m = rule.pattern.search(text)
                if not m:
                    continue
                weight = min(1.0, rule.weight + (HIDDEN_BONUS if where != "text" else 0.0))
                finding = Finding(
                    rule.id, rule.category, round(weight, 3), where, m.group(0)[:160], rule.description,
                    m.start() if where == "text" else -1, m.end() if where == "text" else -1,
                )
                if rule.id not in best or weight > best[rule.id].weight:
                    best[rule.id] = finding
        return sorted(best.values(), key=lambda f: -f.weight)

    def scan(self, text: str) -> ScanResult:
        norm = normalize(text)
        views = scan_views(norm)
        findings = self._match_rules(views)

        rule_score = noisy_or([f.weight for f in findings])
        evasion_score = noisy_or([EVASION_WEIGHTS.get(e, 0.1) for e in norm.evasions])
        ml_score = 0.0
        if self.use_ml:
            ml_score = max(self.classifier.predict_proba(v) for _, v in views)

        risk = noisy_or([rule_score, evasion_score, ML_WEIGHT * ml_score])

        llm_score = None
        llm_reason = ""
        if self.use_llm:
            verdict = llm_judge.judge(norm.text if not norm.hidden_segments else "\n".join(v for _, v in views),
                                      client=self.llm_client)
            if verdict is not None:
                llm_score = verdict.score
                llm_reason = verdict.reason
                risk = (risk + llm_score) / 2

        risk = round(risk, 4)
        return ScanResult(
            verdict=verdict_for(risk, self.flag_at, self.block_at),
            risk=risk,
            rule_score=round(rule_score, 4),
            evasion_score=round(evasion_score, 4),
            ml_score=round(ml_score, 4),
            llm_score=None if llm_score is None else round(llm_score, 4),
            findings=findings,
            evasions=norm.evasions,
            categories=sorted({f.category for f in findings}),
            normalized_text=norm.text,
            llm_reason=llm_reason,
        )


def scan(text: str, **kwargs) -> ScanResult:
    """Convenience wrapper: ``pishield.scan("...")``."""
    return Scanner(**kwargs).scan(text)
