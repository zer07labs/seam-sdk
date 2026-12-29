"""The contexts of a decision and the rights stamp among them. Vectors: ``conformance/v8/stamp-vectors.json``.

A document sent with a decision is sealed by name only. Whoever holds the document can compare: the answer
says whether the decision names exactly these bytes, never whether the stamp is good.
"""

from __future__ import annotations

import hashlib
from typing import Iterable, Optional

from .crypto import CommitmentRefused
from .errors import _fields

__all__ = ["RIGHTS_STAMP_DOC_TYPE", "context_name", "stamp_state"]

#: The ``doc_type`` of a rights stamp.
RIGHTS_STAMP_DOC_TYPE = "loop.rights_stamp.v1"
_BYTES = 2  # the wire type of bytes, text and messages


def context_name(document: bytes) -> str:
    """The name (``ctx_ref``) a decision seals for a document whose bytes came with the request."""
    numbers = ",".join(str(b) for b in bytes(document))
    return "sha256:" + hashlib.sha256(f'{{"content":[{numbers}]}}'.encode()).hexdigest()


def _read(message: bytes, texts: Iterable[int], others: Iterable[int]) -> dict:
    """The text and byte fields of one protobuf message, the last of each; every other field is passed over."""
    out: dict = {}
    for num, wire, value in _fields(message):
        if not 1 <= num < 2**29:
            raise ValueError("field number")
        if num in texts or num in others:
            if wire != _BYTES:
                raise ValueError("wire type")
            out[num] = value.decode("utf-8") if num in texts else value
            if num == 4 and 4 in others:
                _read(value, texts=(1,), others=(2,))
    return out


def _is_stamp(envelope: bytes) -> bool:
    try:
        # SignedDocument: 1 signed_bytes, 2 doc_type, 3 digest, 4 signatures {1 key_id, 2 signature}.
        document = _read(bytes(envelope), texts=(2, 3), others=(1, 4))
    except ValueError:
        return False
    return document.get(2) == RIGHTS_STAMP_DOC_TYPE


def stamp_state(contexts: Optional[Iterable[str]], stamp: Optional[bytes]) -> str:
    """Compare the names a decision seals (:attr:`CommitmentProofReport.contexts`) with a rights stamp, given
    as the exact bytes that were sent (``None``: none to compare):

    * ``"sealed_here"``: the decision names exactly these bytes;
    * ``"not_in_record"``: it names its contexts, and this stamp is not one of them;
    * ``"not_shown"``: it has contexts, and no stamp was given;
    * ``"none"``: it has no context, so no stamp;
    * ``"look_elsewhere"``: ``contexts`` is ``None``, this form does not list them; the seal event covers them.

    No answer changes whether the decision is verified, and none says that the stamp gives the right. Bytes
    that are no rights stamp raise :class:`~seam_sdk.CommitmentRefused` (``not_a_stamp``)."""
    if stamp is not None and not _is_stamp(stamp):
        raise CommitmentRefused("not_a_stamp")
    if contexts is None:
        return "look_elsewhere"
    names = list(contexts)
    if stamp is not None:
        return "sealed_here" if context_name(stamp) in names else "not_in_record"
    return "not_shown" if names else "none"
