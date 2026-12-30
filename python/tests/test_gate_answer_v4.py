"""The shared examples of decision-api's answer v4 (``conformance/answer-v4/vectors.json``).

Read here: ``answers`` (both forms) and ``compact_only``. ``questions``, ``against_question`` and ``admission``
are what decision-api and the runtime check before a seal; the SDK never holds that question."""

import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from seam_sdk import (
    GateAnswerContext,
    GateAnswerKey,
    GateAnswerRefused,
    read_compact_gate_answer_v4,
    read_gate_answer_v4,
)

VEC = json.loads(
    (Path(__file__).parents[2] / "conformance/answer-v4/vectors.json").read_text(
        encoding="utf-8"
    )
)
KEYS = [
    GateAnswerKey(
        k["key_id"],
        bytes.fromhex(k["public_key"]),
        k["not_before_ms"],
        k["not_after_ms"],
    )
    for k in VEC["keys"]
]


def _verdict(row, read):
    try:
        got = read()
    except GateAnswerRefused as e:
        assert not row["accept"], f"{row['name']}: refused as {e.rule}"
        assert e.rule == row["rule"], row["name"]
        return None
    assert row["accept"], f"{row['name']}: accepted, must be refused as {row['rule']}"
    return got


@pytest.mark.parametrize("row", VEC["answers"], ids=lambda r: r["name"])
def test_answers(row):
    results = [_verdict(row, lambda: read_gate_answer_v4(row["full"], KEYS))]
    if row["compact"] is not None:
        compact, context = (
            bytes.fromhex(row["compact"]),
            GateAnswerContext(**row["context"]),
        )
        results.append(
            _verdict(row, lambda: read_compact_gate_answer_v4(compact, context, KEYS))
        )
    for got in filter(None, results):
        assert {
            "reference": got.reference,
            "binds": got.binds,
            "option": got.option,
        } == row["result"]
        assert got.full == row["full"]
        assert got.answer == json.loads(row["full"]["answer_jcs"])


@pytest.mark.parametrize("row", VEC["compact_only"], ids=lambda r: r["name"])
def test_compact_only(row):
    compact, context = (
        bytes.fromhex(row["compact"]),
        GateAnswerContext(**row["context"]),
    )
    _verdict(row, lambda: read_compact_gate_answer_v4(compact, context, KEYS))


def test_an_input_that_changes_while_it_is_read():
    """What binds is what the signature covers, also when the caller's object gives another answer later."""
    rows = {r["name"]: r for r in VEC["answers"]}
    paused, acts = rows["no_score_refused_paused"], rows["model_inside_limits"]

    class Changing(Mapping):
        reads = 0

        def __getitem__(self, key):
            if key != "answer_jcs":
                return paused["full"][key]
            self.reads += 1
            return (paused if self.reads <= self.turn else acts)["full"][key]

        def __iter__(self):
            return iter(paused["full"])

        def __len__(self):
            return 3

    for turn in range(6):
        full = Changing()
        full.turn = turn
        try:
            got = read_gate_answer_v4(full, KEYS)
        except GateAnswerRefused:
            continue
        assert got.binds is None and got.full == paused["full"]
