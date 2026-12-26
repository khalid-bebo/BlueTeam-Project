"""Time and token count of the local LLM for the stored incidents. Run on the lab PC, after a replay:

    python -m lab.measure_llm
"""
import statistics
import time

import requests

from blueteam import explainer
from blueteam.models import ROOT, load_config
from blueteam.store import Store


def main():
    cfg = load_config()
    items = Store(ROOT / cfg["paths"]["database"]).incidents()
    replies, real_post = [], requests.post

    def recording_post(*args, **kwargs):
        reply = real_post(*args, **kwargs)
        replies.append(reply.json())
        return reply

    explainer.requests.post = recording_post
    times = []
    for item in items:
        before, start = len(replies), time.perf_counter()
        explainer.llm_summary(item, cfg)
        if len(replies) > before:
            times.append(time.perf_counter() - start)
    if not times:
        raise SystemExit("No answer from the LLM. Is Ollama running, and was a replay done first?")
    tokens = [r.get("prompt_eval_count", 0) + r.get("eval_count", 0) for r in replies]
    print(f"model {cfg['llm']['model']}, {len(times)} calls")
    print(f"seconds per call: median {statistics.median(times):.1f}, max {max(times):.1f}")
    print(f"tokens per call: average {statistics.mean(tokens):.0f}")
    print("API cost: 0 (local model). Compute cost is the time above on your PC.")


if __name__ == "__main__":
    main()
