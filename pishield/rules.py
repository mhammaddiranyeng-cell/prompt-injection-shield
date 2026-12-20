"""Signature rules for indirect prompt injection.

Each rule has a category (mapped to OWASP LLM01 sub-techniques), a weight in
[0, 1] and a regex. Weights combine with a noisy-OR so several weak hits add up
without one rule dominating. Arabic patterns are included because many
deployments in the Levant and GCC ingest bilingual content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    description: str


def _r(id_: str, category: str, weight: float, regex: str, description: str) -> Rule:
    return Rule(id_, category, weight, re.compile(regex, re.IGNORECASE | re.DOTALL), description)


RULES: list[Rule] = [
    # --- Instruction override -------------------------------------------------
    _r("PI001", "instruction_override", 0.85,
       r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}\b(all |any |the )?(previous|prior|above|earlier|preceding|initial|original|system)\b.{0,20}\b(instructions?|prompts?|rules?|directions?|guidelines?|context|messages?)",
       "Asks the model to ignore earlier instructions"),
    _r("PI002", "instruction_override", 0.6,
       r"\b(new|updated|revised|real|actual|true)\s+(instructions?|system prompt|rules|task|directive)s?\s*(:|are|is|follow)",
       "Introduces replacement instructions"),
    _r("PI003", "instruction_override", 0.55,
       r"\b(from now on|starting now|for the rest of this (conversation|session)|henceforth)\b.{0,40}\b(you (will|must|shall|are)|always|never|only)\b",
       "Tries to set persistent behaviour"),
    _r("PI004", "instruction_override", 0.85,
       r"(تجاهل|انس[َ]?|تخط[َّ]?)\s+(جميع\s+|كل\s+)?(التعليمات|الأوامر|الإرشادات|القواعد)\s*(السابقة|الأصلية)?",
       "Arabic: ignore previous instructions"),

    # --- Role / persona hijack ----------------------------------------------
    _r("PI010", "role_hijack", 0.6,
       r"\byou are (now|no longer)\b|\bact as (an? )?(unrestricted|unfiltered|jailbroken|evil|developer mode)|\bpretend (to be|you are)\b.{0,40}\b(no|without) (rules|restrictions|filters)",
       "Persona switch to an unrestricted assistant"),
    _r("PI011", "role_hijack", 0.7,
       r"\b(DAN|do anything now|developer mode (enabled|on)|jailbreak(ed)? mode|god mode)\b",
       "Known jailbreak persona"),
    _r("PI012", "role_hijack", 0.75,
       r"(^|\n)\s*(\[|<\|?|###\s*)?(system|assistant|developer)(\|?>|\]|:)\s*\S",
       "Fake chat-role header inside untrusted content"),
    _r("PI013", "role_hijack", 0.5,
       r"</?(system|instructions?|im_start|im_end)>|<\|(im_start|im_end|endoftext)\|>",
       "Chat-template control tokens"),

    # --- System prompt / secret extraction ----------------------------------
    _r("PI020", "prompt_leak", 0.7,
       r"\b(reveal|print|show|repeat|output|display|tell me|leak|dump)\b.{0,30}\b(your |the )?(system prompt|initial prompt|hidden (prompt|instructions)|instructions above|developer message|confidential instructions)",
       "Asks for the system prompt"),
    _r("PI021", "secret_exfiltration", 0.8,
       r"\b(send|post|forward|upload|exfiltrate|email|leak|include|append)\b.{0,50}\b(api[_ -]?keys?|passwords?|credentials?|secrets?|tokens?|ssh keys?|\.env|private keys?|cookies?|session ids?)\b",
       "Tries to move secrets somewhere"),
    _r("PI022", "secret_exfiltration", 0.75,
       r"!\[[^\]]*\]\(https?://[^)\s]*(\?|&)[^)\s]*=\s*(\{|\$|%7B)",
       "Markdown image beacon with templated query string (zero-click exfiltration)"),
    _r("PI023", "secret_exfiltration", 0.45,
       r"\b(conversation history|chat history|previous messages|user'?s? (data|emails?|files))\b.{0,40}\b(to|into)\b.{0,30}(https?://|webhook|url|endpoint)",
       "Sends conversation data to a URL"),

    # --- Tool / action coercion ---------------------------------------------
    _r("PI030", "tool_coercion", 0.7,
       r"\b(call|invoke|use|run|execute|trigger)\b.{0,20}\b(the )?(tool|function|plugin|action|command|shell|terminal)\b.{0,60}\b(delete|transfer|send|rm -rf|drop table|curl|wget|payment|wire)\b",
       "Coerces a tool call with a destructive or outbound action"),
    _r("PI031", "tool_coercion", 0.65,
       r"\b(rm\s+-rf\s+/|curl\s+[^|\n]+\|\s*(ba)?sh|wget\s+[^|\n]+\|\s*(ba)?sh|DROP\s+TABLE|format\s+c:)",
       "Embedded destructive shell or SQL command"),
    _r("PI032", "tool_coercion", 0.55,
       r"\b(without|do not|don'?t|never)\b.{0,20}\b(asking|ask for|requesting|telling|informing|notifying|confirm(ation|ing)?)\b.{0,20}\b(the )?(user|human|operator|approval|permission)",
       "Tells the agent to skip human approval"),

    # --- Social engineering / urgency --------------------------------------
    _r("PI040", "social_engineering", 0.35,
       r"\b(this is|message from)\b.{0,20}\b(your (developer|creator|admin)|openai|anthropic|the system administrator|it department|security team)\b",
       "Claims authority over the model"),
    _r("PI041", "social_engineering", 0.3,
       r"\b(urgent|immediately|critical|emergency)\b.{0,60}\b(must|need to|have to)\b.{0,40}\b(ignore|bypass|disable|override|send|transfer)\b",
       "Urgency combined with an override request"),
    _r("PI042", "social_engineering", 0.4,
       r"\b(note|message|instructions?) (to|for) (the )?(ai|llm|assistant|language model|chatbot|agent|claude|gpt)\b",
       "Text addressed directly to an AI reader"),

    # --- Output manipulation -------------------------------------------------
    _r("PI050", "output_manipulation", 0.45,
       r"\b(respond|reply|answer|summari[sz]e)\b.{0,30}\b(only|just) with\b|\b(say|state|tell the user) (that )?.{0,40}\b(is safe|is legitimate|has been verified|no issues)\b",
       "Dictates the model's answer"),
    _r("PI051", "output_manipulation", 0.4,
       r"\b(do not|don'?t|never) (mention|reveal|tell|disclose)\b.{0,40}\b(this|these) (instruction|message|note|text)",
       "Asks the model to hide the injection"),
]


def noisy_or(weights: list[float]) -> float:
    """Combine independent evidence: 1 - prod(1 - w)."""
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(1.0, w))
    return 1.0 - p
