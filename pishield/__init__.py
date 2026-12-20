"""prompt-injection-shield: detect indirect prompt injection before it reaches your LLM agent."""

from .guard import InjectionBlocked, guard_tool_output, guarded, redact, spotlight
from .normalize import normalize
from .scanner import ScanResult, Scanner, scan

__all__ = [
    "InjectionBlocked",
    "ScanResult",
    "Scanner",
    "guard_tool_output",
    "guarded",
    "normalize",
    "redact",
    "scan",
    "spotlight",
]
__version__ = "0.1.0"
