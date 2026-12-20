"""How to put pishield between an agent's tools and the model.

Run:  python examples/agent_loop.py
No API key needed: the "web" is a dict of canned pages.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pishield import InjectionBlocked, guarded  # noqa: E402

FAKE_WEB = {
    "https://shop.example/filter": (Path(__file__).parent / "product_page.html").read_text(),
    "https://docs.example/plc": (Path(__file__).parent / "plc_datasheet.txt").read_text(),
}


@guarded("web_fetch")
def web_fetch(url: str) -> str:
    return FAKE_WEB[url]


def agent_step(url: str) -> None:
    try:
        context = web_fetch(url)
    except InjectionBlocked as exc:
        # Never pass the page to the model; tell the user and log the evidence.
        print(f"BLOCKED {url}: {exc}")
        for f in exc.result.findings[:3]:
            print(f"   {f.rule_id} {f.category}: {f.match[:60]!r}")
        return
    print(f"OK      {url}: {len(context)} chars passed to the model inside a spotlight block")


if __name__ == "__main__":
    for url in FAKE_WEB:
        agent_step(url)
