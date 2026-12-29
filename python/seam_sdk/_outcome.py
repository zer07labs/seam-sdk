"""Branchpoint BP-2 / plan 47 OI-R1 outcome fields on ``ReportOutcome`` (``reward``, ``metrics``,
``observed_at_millis``) and the OI-R6 wire-feature names that gate them.

The checks here mirror the runtime's request-shape validation (``seamd::facade::validate_outcome_shape``)
so a malformed value is refused **before any RPC** — an outcome report is permanent, and an invalid one
must never reach the wire. The one runtime check that needs the sealed record, ``observed_at`` lying in
``[sealed_at, now + 300 s]``, stays server-side. Shared by the sync and async clients.
"""

from __future__ import annotations

import math
import random
import time
import unicodedata
import re
from datetime import datetime, timezone
from typing import Dict, Mapping, Optional, Tuple, Union

import grpc

from .errors import SeamRpcError

# OI-R6 wire features (seam-runtime ``docs/specs/wire-features.md``). A name is never reused or renamed.
WIRE_FEATURE_ENROLL_KIND = "enroll.kind"
"""Enrolment accepts a ``kind`` (runtime 0.71.0+)."""
WIRE_FEATURE_OUTCOME_REWARD_METRICS = "outcome.reward_metrics"
"""``ReportOutcome`` accepts ``reward`` and ``metrics`` (runtime BP-2c)."""
WIRE_FEATURE_OUTCOME_OBSERVED_AT = "outcome.observed_at"
"""``ReportOutcome`` accepts ``observed_at`` (runtime BP-2c)."""
WIRE_FEATURE_OUTCOME_RESULT = "outcome.result"
"""``ReportOutcome`` tells "wrong" from "not given" (``correct=None``)."""
WIRE_FEATURE_CERT_REF = "feature_flag.cert_ref"
"""This replica consumes the ``cert_ref`` feature flag (runtime 0.91.0): typed
``decision-cert:sha256:<hex>`` evaluation refs, and ``DecisionSealed.certificate``."""
WIRE_FEATURE_AUTHORIZE_RECORDS = "feature_flag.authorize_records"
"""This replica consumes the ``authorize_records`` feature flag (runtime 0.153.0, R5b): an
``AuthorizeRequest.decision`` is recorded where the tenant's flag and section resolve, and
``GetAuthorizeRecord`` serves it back. Advertised by the build, not per tenant: absent means the replica
cannot serve records at all; present does not mean a given tenant has them on."""

# The runtime's limits (``seamd::facade::OUTCOME_METRICS_MAX`` / ``OUTCOME_METRIC_KEY_MAX``).
OUTCOME_METRICS_MAX = 16
_METRIC_KEY = re.compile(r"[a-z][a-z0-9_]{0,62}")
_U64_MAX = (1 << 64) - 1
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

ObservedAt = Union[datetime, int]

# The one refusal of ``ReportOutcome`` that is tried again: ``FAILED_PRECONDITION`` with this reason. The
# decision is sealed and this runtime cannot read it yet (seamd ``record_lookup.rs``); nothing was recorded.
# ``NOT_FOUND`` is a real miss.
_NOT_YET_KNOWN_REASON = "RECORD_UNAVAILABLE"
#: How long after the first such refusal another attempt may still start, in seconds.
OUTCOME_NOT_YET_KNOWN_RETRY_S = 5.0
_RETRY_BASE_S = 0.05
_RETRY_MAX_S = 0.5

# The statuses that say the runtime refused the report. Any other (a deadline, a dropped connection, an
# internal error) can also follow a report that was recorded. So can ``RESOURCE_EXHAUSTED`` without a Seam
# reason: gRPC itself answers it for a reply that is too large to receive.
_REFUSED = frozenset(
    {
        grpc.StatusCode.INVALID_ARGUMENT,
        grpc.StatusCode.FAILED_PRECONDITION,
        grpc.StatusCode.PERMISSION_DENIED,
        grpc.StatusCode.UNAUTHENTICATED,
        grpc.StatusCode.NOT_FOUND,
        grpc.StatusCode.ALREADY_EXISTS,
        grpc.StatusCode.OUT_OF_RANGE,
        grpc.StatusCode.UNIMPLEMENTED,
    }
)


class OutcomeRetry:
    """The attempts of ONE ``report_outcome`` call, a ticket refresh in between included."""

    def __init__(self) -> None:
        self._until: Optional[float] = None
        self._waits = 0

    def wait_after(self, exc: SeamRpcError) -> Optional[float]:
        """Note on ``exc`` whether the report may have been recorded; the seconds to wait before the same
        report is sent again, or ``None`` when ``exc`` must be raised."""
        exc.may_have_happened = exc.code() not in _REFUSED and not (
            exc.code() is grpc.StatusCode.RESOURCE_EXHAUSTED and exc.reason
        )
        if (
            exc.code() is not grpc.StatusCode.FAILED_PRECONDITION
            or exc.reason != _NOT_YET_KNOWN_REASON
        ):
            return None
        now = time.monotonic()
        if self._until is None:
            self._until = now + OUTCOME_NOT_YET_KNOWN_RETRY_S
        delay = min(_RETRY_MAX_S, _RETRY_BASE_S * 2**self._waits)
        delay *= random.uniform(0.5, 1.0)
        self._waits += 1
        return delay if now + delay < self._until else None


def _finite(name: str, v: object) -> float:
    # ``bool`` is an ``int`` subclass: ``reward=True`` is a caller bug, never a 1.0.
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise TypeError(f"{name} must be a float, got {type(v).__name__}")
    try:
        f = float(v)
    except (
        OverflowError
    ):  # an int beyond the f64 range (e.g. 10**400) is not finite either
        f = math.inf
    if not math.isfinite(f):
        raise ValueError(
            f"{name} must be a finite number (NaN and ±infinity are refused); "
            "the runtime refuses it with INVALID_ARGUMENT"
        )
    return f


def _observed_at_millis(observed_at: ObservedAt) -> int:
    if isinstance(observed_at, datetime):
        if observed_at.tzinfo is None or observed_at.utcoffset() is None:
            # A naive datetime has no instant: guessing local time or UTC would silently shift the
            # source-event time by the machine's offset.
            raise ValueError(
                "observed_at must be a timezone-aware datetime (or integer ms since the Unix epoch)"
            )
        # Integer arithmetic on the timedelta, not ``timestamp() * 1000`` — float rounding would move
        # some instants by a millisecond.
        td = observed_at - _EPOCH
        ms = (td.days * 86_400 + td.seconds) * 1000 + td.microseconds // 1000
    elif isinstance(observed_at, int) and not isinstance(observed_at, bool):
        ms = observed_at
    else:
        raise TypeError(
            "observed_at must be a timezone-aware datetime or integer ms since the Unix epoch, "
            f"got {type(observed_at).__name__}"
        )
    if not 0 <= ms <= _U64_MAX:
        raise ValueError(
            "observed_at must not be before the Unix epoch (ms must fit a u64)"
        )
    return ms


def check_outcome_fields(
    reward: Optional[float],
    metrics: Optional[Mapping[str, float]],
    observed_at: Optional[ObservedAt],
) -> Tuple[Optional[float], Dict[str, float], Optional[int]]:
    """Validate the BP-2 fields the way the runtime does and return ``(reward, metrics, observed_at_millis)``
    ready for the request. ``metrics=None`` and ``metrics={}`` are the same: absent (the v1 digest)."""
    r = None if reward is None else _finite("reward", reward)
    m: Dict[str, float] = {}
    if metrics is not None:
        if not isinstance(metrics, Mapping):
            raise TypeError(
                f"metrics must be a mapping of str to float, got {type(metrics).__name__}"
            )
        if len(metrics) > OUTCOME_METRICS_MAX:
            raise ValueError(
                f"metrics carries {len(metrics)} entries; at most {OUTCOME_METRICS_MAX} are accepted"
            )
        for k, v in metrics.items():
            if not isinstance(k, str) or _METRIC_KEY.fullmatch(k) is None:
                # Not echoed: the runtime does not echo it either (caller text bound for a SIEM).
                raise ValueError("a metrics key does not match ^[a-z][a-z0-9_]{0,62}$")
            m[k] = _finite("metrics values", v)
    t = None if observed_at is None else _observed_at_millis(observed_at)
    return r, m, t


# learn-from-decisions (decision lifecycle, ``docs/specs/decision-lifecycle-api.v1.md``): the outcome label
# fields, ``ReportOutcomeRequest`` tags 8-11. The checks mirror the proto's text and the runtime's shape rules
# (``seamd::outcome_labels::validate``) that need no domain policy. The absent-class case is left to the
# runtime, because what an absent class means depends on the domain.
LABEL_MAX = 128
"""A label is 1-128 Unicode scalar values, none in category Cc."""
SOURCE_EVENT_ID_MAX = 256
"""A ``source_event_id`` is 1-256 UTF-8 bytes."""

# ``seam.api.v1.LabelClass`` numbers, by name. Kept in step with the generated enum by
# ``tests/test_report_outcome_labels.py``. The SDK refuses a number this table does not know.
_LABEL_CLASSES = {
    "LABEL_CLASS_UNSPECIFIED": 0,
    "LABEL_CLASS_SETTLED": 1,
    "LABEL_CLASS_PROVISIONAL": 2,
    "LABEL_CLASS_EXECUTION": 3,
    "LABEL_CLASS_ADJUDICATION": 4,
}
_LABEL_CLASS_UNSPECIFIED = 0
_LABEL_CLASS_EXECUTION = 3
# Every class but EXECUTION carries a label.
_LABEL_CLASSES_WITH_LABEL = frozenset({1, 2, 4})

LabelClassArg = Union[int, str]


def _label_class_number(label_class: LabelClassArg) -> int:
    if isinstance(label_class, bool):
        raise TypeError("label_class must be a LabelClass number or name, got bool")
    if isinstance(label_class, int):
        n = label_class
        if n not in _LABEL_CLASSES.values():
            raise ValueError(
                "label_class is not a known LabelClass number; the runtime refuses it with INVALID_ARGUMENT"
            )
    elif isinstance(label_class, str):
        if label_class not in _LABEL_CLASSES:
            # Not echoed: caller text.
            raise ValueError(
                "label_class is not a LabelClass name (LABEL_CLASS_SETTLED, LABEL_CLASS_PROVISIONAL, "
                "LABEL_CLASS_EXECUTION or LABEL_CLASS_ADJUDICATION)"
            )
        n = _LABEL_CLASSES[label_class]
    else:
        raise TypeError(
            f"label_class must be a LabelClass number or name, got {type(label_class).__name__}"
        )
    if n == _LABEL_CLASS_UNSPECIFIED:
        raise ValueError(
            "label_class UNSPECIFIED sent explicitly is refused by the runtime; leave label_class "
            "unset (None) instead"
        )
    return n


def _utf8(name: str, v: object) -> bytes:
    if not isinstance(v, str):
        raise TypeError(f"{name} must be a str, got {type(v).__name__}")
    try:
        return v.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate is not a Unicode scalar value and cannot go on the wire.
        raise ValueError(f"{name} must be valid Unicode (no lone surrogates)") from None


def check_label_fields(
    label: Optional[str],
    label_class: Optional[LabelClassArg],
    source_event_id: Optional[str],
    decision_context: Optional[str],
) -> Tuple[Optional[str], Optional[int], Optional[str], Optional[str]]:
    """Validate the outcome label fields and return ``(label, label_class_number, source_event_id,
    decision_context)`` ready for the request. ``None`` leaves a field absent. ``label_class`` is a
    ``seam.api.v1.LabelClass`` number or its full enum name (``"LABEL_CLASS_SETTLED"``). No caller text is
    echoed in an error."""
    n = None if label_class is None else _label_class_number(label_class)
    if label is not None:
        _utf8("label", label)
        if not 1 <= len(label) <= LABEL_MAX or any(
            unicodedata.category(ch) == "Cc" for ch in label
        ):
            raise ValueError(
                f"label must be 1-{LABEL_MAX} characters with no control character (category Cc); "
                "the runtime refuses it with INVALID_ARGUMENT"
            )
    if n == _LABEL_CLASS_EXECUTION and label is not None:
        raise ValueError(
            "an EXECUTION outcome carries no label (label_class=EXECUTION with a label)"
        )
    if n in _LABEL_CLASSES_WITH_LABEL and label is None:
        raise ValueError(
            "label is required with label_class SETTLED, PROVISIONAL and ADJUDICATION"
        )
    if (
        source_event_id is not None
        and not 1
        <= len(_utf8("source_event_id", source_event_id))
        <= SOURCE_EVENT_ID_MAX
    ):
        raise ValueError(
            f"source_event_id must be 1-{SOURCE_EVENT_ID_MAX} UTF-8 bytes; "
            "the runtime refuses it with INVALID_ARGUMENT"
        )
    if decision_context is not None:
        # Opaque: only that it can go on the wire as a proto string.
        _utf8("decision_context", decision_context)
    return label, n, source_event_id, decision_context
