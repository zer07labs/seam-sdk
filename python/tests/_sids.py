"""Session ids for tests: one fresh UUIDv7 per label, stable for the life of the test process.

The SDK refuses any session id but a canonical UUIDv7 before any RPC (Stage B D2), so a test names a
session by label and reads back the same minted id wherever it needs it again.
"""

from __future__ import annotations

from functools import lru_cache

from seam_sdk import new_session_id


@lru_cache(maxsize=None)
def sid(label: str) -> str:
    """The UUIDv7 this process minted for ``label`` (minted on first use)."""
    return new_session_id()
