"""The error classes seal-tier verbs answer since seam-runtime#2761 (c4e0ab0eb), read by the retry tables.

#2761 re-mapped what ``IssueChallenge``, ``RunDecision`` and ``OpenSession`` answer:

* nonce store full: ``RESOURCE_EXHAUSTED`` ``QUOTA_EXCEEDED`` + ``RetryInfo`` (was ``UNAVAILABLE``
  ``CHALLENGE_REFUSED``; HTTP 429, was 503);
* nonce store fault, and every fail-open fault of a seal verb: ``FAILED_PRECONDITION``
  ``REFUSAL_UNRECORDED`` + ``RetryInfo`` 1s;
* a replica whose directory is stale: ``FAILED_PRECONDITION`` ``CONFIG_STALE`` + ``RetryInfo`` 5s;
* a session id already in use: ``INVALID_ARGUMENT`` ``COORDINATION``, no ``RetryInfo`` (was
  ``ALREADY_EXISTS`` ``SESSION_ALREADY_EXISTS``) — never retried.

Wire shapes checked against seam-runtime origin/main (``crates/seamd/src/grpc.rs``,
``crates/seam-trust-aitp/src/lib.rs`` ``ChallengeRefusal``, ``authorize::seal_verb_refusal``).
"""

import grpc
import pytest

from seam_sdk import (
    CONFIG_STALE_REASON,
    RetryDecision,
    is_config_stale,
    is_not_governed,
    is_overloaded,
    is_refusal_unrecorded,
    is_retryable,
    load_shed_retry_classifier,
    with_session_retry,
)
from seam_sdk.errors import (
    FailedPreconditionError,
    InvalidArgumentError,
    ResourceExhaustedError,
    UnavailableError,
)
from test_error_details import KEY, error_info, retry_info, status


def _refusal(cls, code, reason, delay=None, message="refused"):
    details = [error_info(reason)]
    if delay is not None:
        details.append(retry_info(delay))
    return cls(code, message, ((KEY, status(code.value[0], *details)),))


def store_full():
    return _refusal(
        ResourceExhaustedError,
        grpc.StatusCode.RESOURCE_EXHAUSTED,
        "QUOTA_EXCEEDED",
        3,
        "quota exceeded: admission nonce store at capacity",
    )


def store_fault():
    return _refusal(
        FailedPreconditionError,
        grpc.StatusCode.FAILED_PRECONDITION,
        "REFUSAL_UNRECORDED",
        1,
    )


def config_stale():
    return _refusal(
        FailedPreconditionError,
        grpc.StatusCode.FAILED_PRECONDITION,
        "CONFIG_STALE",
        5,
        "this replica has not confirmed its governing config with the control plane within "
        "the staleness bound (directory); retry later",
    )


def id_in_use():
    return _refusal(
        InvalidArgumentError,
        grpc.StatusCode.INVALID_ARGUMENT,
        "COORDINATION",
        None,
        "the session id is already in use: run the decision under a new session id",
    )


def test_a_full_nonce_store_is_quota_exceeded_and_backs_off_by_its_hint():
    err = store_full()
    assert is_overloaded(err)
    assert load_shed_retry_classifier(err) == RetryDecision(3.0)


def test_a_nonce_store_fault_is_refusal_unrecorded_and_retried_unchanged():
    err = store_fault()
    assert is_refusal_unrecorded(err) and is_retryable(err)
    assert not is_overloaded(err)
    assert load_shed_retry_classifier(err) == RetryDecision(1.0)


def test_a_stale_directory_is_config_stale_and_backs_off_by_its_hint():
    err = config_stale()
    assert CONFIG_STALE_REASON == "CONFIG_STALE"
    assert is_config_stale(err)
    # Not a blind re-invoke: its remedy is to wait out the replica's sync, so only the opt-in
    # load-shed classifier retries it.
    assert not is_retryable(err)
    assert not is_overloaded(err)
    assert load_shed_retry_classifier(err) == RetryDecision(5.0)


def test_config_stale_is_recognised_on_status_and_reason_only():
    assert not is_config_stale(
        _refusal(UnavailableError, grpc.StatusCode.UNAVAILABLE, "CONFIG_STALE", 5)
    )
    assert not is_config_stale(store_fault())
    assert not is_config_stale(ValueError("CONFIG_STALE"))


def test_a_session_id_in_use_is_coordination_and_never_retried():
    err = id_in_use()
    assert err.reason == "COORDINATION"
    assert not is_retryable(err)
    assert not is_overloaded(err)
    assert not is_not_governed(err)
    assert load_shed_retry_classifier(err) is None


@pytest.mark.parametrize("make", [store_full, store_fault, config_stale])
def test_the_load_shed_classifier_reissues_the_same_call_without_a_fresh_challenge(
    make,
):
    calls, slept, refreshed = [], [], []

    def call():
        calls.append(1)
        if len(calls) == 1:
            raise make()
        return "sealed"

    out = with_session_retry(
        call,
        classifier=load_shed_retry_classifier,
        refresh_challenge=lambda: refreshed.append(1),
        sleep=slept.append,
        rng=lambda: 0.0,
        budget_s=30,
    )
    assert out == "sealed"
    assert len(calls) == 2
    assert refreshed == []
    assert slept == [make().retry_after]


def test_the_load_shed_classifier_does_not_reissue_an_id_in_use():
    calls = []

    def call():
        calls.append(1)
        raise id_in_use()

    with pytest.raises(InvalidArgumentError):
        with_session_retry(
            call, classifier=load_shed_retry_classifier, sleep=lambda _s: None
        )
    assert len(calls) == 1


# ── A CONFIG_STALE refusal of a guarded write has burned its proof, like REFUSAL_UNRECORDED ───────
#
# The runtime records a guarded write's signature as seen before the freshness check runs (the seal
# admission hook refuses CONFIG_STALE after it), so the load-shed classifier's re-send under the same
# ticket would be refused ``request_replayed``. The client drops the ticket so the re-send re-admits.

from test_credential_refresh import OLD, _cached, _invoke, _seed  # noqa: E402
from test_credential_wiring import CRED_SEED  # noqa: E402
from test_refusal_unrecorded import GUARDED, _RefusingWire  # noqa: E402
from seam_sdk import Agent  # noqa: E402
from test_credential_refresh import _Harness  # noqa: E402
from test_refusal_unrecorded import READS_AND_OUTCOME  # noqa: E402


@pytest.fixture(params=["sync", "aio"])
def h(request):
    harness = _Harness(request.param == "aio")
    yield harness
    harness.close()


@pytest.mark.parametrize("verb", GUARDED)
def test_config_stale_on_a_guarded_write_drops_the_burned_ticket(h, verb):
    wire = _RefusingWire()
    cred = Agent(CRED_SEED)
    client = h.client(wire)
    _seed(client, cred)
    wire.refuse[verb] = config_stale()

    with pytest.raises(FailedPreconditionError) as exc:
        _invoke(h, client, verb, cred)

    assert is_config_stale(exc.value)
    assert len(wire.of(verb)) == 1, "the SDK itself never retries it"
    assert _cached(client, cred) is None


@pytest.mark.parametrize("verb", READS_AND_OUTCOME)
def test_config_stale_on_an_unguarded_call_keeps_the_ticket(h, verb):
    wire = _RefusingWire()
    cred = Agent(CRED_SEED)
    client = h.client(wire)
    _seed(client, cred)
    wire.refuse[verb] = config_stale()

    with pytest.raises(FailedPreconditionError):
        _invoke(h, client, verb, cred)

    assert _cached(client, cred) == OLD
