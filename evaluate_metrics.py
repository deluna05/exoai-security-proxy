"""Offline, exact typed spans. Run from the repository root."""
import json
import math
import os
import platform
import re
import time
from pathlib import Path

from ai_guardrail import AIGuardrail
from evaluation_data import BENIGN, KINDS, SEED, dataset

TOKEN = re.compile(r"\[CONFIDENTIAL_([A-Z]+)_\d+\]")


def engine_spans(engine, text):
    masked, mapping, audit = engine.sanitize_prompt(text)
    if audit["status"] != "SECURE":
        raise ValueError("Unexpected block in entity corpus")
    spans, offset, previous = set(), 0, 0
    for match in TOKEN.finditer(masked):
        offset += match.start() - previous
        original = mapping[match[0]]
        end = offset + len(original)
        if text[offset:end] != original:
            raise ValueError("Span reconstruction failed")
        spans.add((match[1], offset, end))
        offset, previous = end, match.end()
    if engine.restore_response(masked, mapping) != text:
        raise ValueError("Round trip mismatch")
    return spans


def baseline(engine, text):
    # Same candidate patterns, no date/checksum filters. Fifth digit splits IIN/BIN.
    spans = set()
    for kind, pattern in [("ID", engine.iin_bin_pattern), ("CARD", engine.credit_card_pattern),
                          ("IBAN", engine.iban_pattern), ("EMAIL", engine.email_pattern),
                          ("PHONE", engine.phone_pattern)]:
        for match in re.finditer(pattern, text):
            label = ("IIN" if int(match[0][4]) < 4 else "BIN") if kind == "ID" else kind
            spans.add((label, match.start(), match.start() + len(match[0].rstrip())))
    return spans


def scores(engine, rows, detector):
    gold, detected = set(), set()
    for i, (text, labels) in enumerate(rows):
        gold.update((k, i, start, end) for k, start, end in labels)
        detected.update((k, i, start, end) for k, start, end in detector(engine, text))
    result = {}
    for kind in (*KINDS, "micro"):
        g, d = ({x for x in items if kind == "micro" or x[0] == kind}
                for items in (gold, detected))
        tp, fp, fn = len(g & d), len(d - g), len(g - d)
        def ratio(n, denom):
            return round(n / denom, 6) if denom else None
        result[kind] = dict(tp=tp, fp=fp, fn=fn, precision=ratio(tp, tp+fp),
                            recall=ratio(tp, tp+fn), f1=ratio(2*tp, 2*tp+fp+fn))
    return result


def latency(engine, rows, warmup=200, iterations=3000):
    samples = []
    for i in range(warmup + iterations):
        text = rows[i % len(rows)][0]
        start = time.perf_counter_ns()
        engine.sanitize_prompt(text)
        elapsed = time.perf_counter_ns() - start
        if i >= warmup:
            samples.append(elapsed)
    samples.sort()
    return dict(warmup=warmup, iterations=iterations, core_microseconds={
        f"p{p}": samples[math.ceil(p * iterations / 100)-1] / 1000 for p in (50, 95, 99)})


def evaluate():
    engine, rows = AIGuardrail(), dataset()
    blocked = sum(engine.sanitize_prompt(t)[2]["status"] == "BLOCKED" for t in BENIGN)
    return dict(seed=SEED, rows=len(rows), gold=sum(len(g) for _, g in rows),
                method="literal span labels, three prefixes, seeded shuffle, nearest rank",
                python=platform.python_version(), system=platform.system(),
                architecture=platform.machine(), logical_cpus=os.cpu_count(),
                engine=scores(engine, rows, engine_spans), regex=scores(engine, rows, baseline),
                benign=dict(blocked=blocked, total=len(BENIGN), rate=blocked/len(BENIGN)),
                latency=latency(engine, rows))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, help="New JSON file (never overwrite)")
    args = parser.parse_args()
    report = json.dumps(evaluate(), indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as out:
            out.write(report)
    print(report, end="")
