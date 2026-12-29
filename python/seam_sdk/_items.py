"""Record format v8's content fields: the items a decision was made on, and who asked for it.

Three bodies, each read strictly (one wrong byte refuses the whole body):

* items (:func:`decode_items`): up to 16 typed items. A held item names a message part by its proof and by
  the hash of its stored bytes, never by its text;
* item secrets (:func:`decode_item_secrets`): the key and salt of each held item. Never in a proof;
* requester (:func:`decode_requester`).

``seam-commitment-digest:v8`` signs :func:`items_hash`, the critical item types and :func:`requester_hash`,
so a proof can leave a body out and still verify. Every refusal is a :class:`CommitmentRefused`.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Optional, Union

from .crypto import (
    CommitmentRefused,
    _bytes_or_hex,
    _content_hash,
    _critical_types_slot,
    _FrameReader,
    items_hash,
    requester_hash,
)

__all__ = [
    "Amount",
    "DecidedAmount",
    "DecisionItem",
    "DecodedItems",
    "HeldItem",
    "ItemSecret",
    "ReferenceItem",
    "Requester",
    "UnreadItem",
    "check_part_proof",
    "currency_decimals",
    "decode_item_secrets",
    "decode_items",
    "decode_requester",
    "items_hash",
    "part_proof",
    "requester_hash",
]

ITEMS_MAX_LEN = 4096
ITEMS_MAX_COUNT = 16
#: From this item type up a reader that does not know the type must refuse the decision.
CRITICAL_TYPE_MIN = 0x8000
_HELD = 0x8001
_REFERENCE = 0x0001
_DECISION = 0x0002
_DECIDED_AMOUNT = 0x0003
_PART_MAX_LEN = 16 * 1024 * 1024
#: The smallest stored part: one byte of text plus the seal's own bytes.
_STORED_MIN_LEN = 42
_U32_MAX = 2**32 - 1
_LOWER_HEX = re.compile(r"(?:[0-9a-f]{2})*")
_CURRENCY = re.compile(r"[A-Z]{3}")
_UNIT = re.compile(r"[a-z][a-z0-9_]{0,31}")
# The decimals of each currency (ISO 4217 list one, published 2026-09-17). The table only grows, and the
# decimals of a code never change.
_CURRENCIES = {
    0: "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF",
    2: "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD BTN BWP BYN BZD "
    "CAD CDF CHE CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP "
    "GEL GHS GIP GMD GTQ GYD HKD HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK "
    "LBP LKR LRD LSL MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO "
    "NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD RUB SAR SBD SCR SDG SEK SGD SHP SLE SOS "
    "SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH USD USN UYU UZS VED VES WST "
    "XAD XCD XCG YER ZAR ZMW ZWG",
    3: "BHD IQD JOD KWD LYD OMR TND",
    4: "CLF UYW",
}
_DECIMALS = {code: d for d, codes in _CURRENCIES.items() for code in codes.split()}


@dataclass(frozen=True)
class HeldItem:
    """A message part the runtime holds, by its hashes. ``proof`` binds the text (:func:`part_proof`),
    ``stored_hash`` the encrypted bytes."""

    type: int
    role: int
    media: int
    message_number: int
    plain_length: int
    stored_length: int
    proof: bytes
    stored_hash: bytes
    kind: str = field(default="held", init=False)


@dataclass(frozen=True)
class ReferenceItem:
    """Something held in another system, by its name there; ``hash`` when the caller gave one."""

    type: int
    system: str
    id: str
    hash: Optional[bytes]
    kind: str = field(default="reference", init=False)


@dataclass(frozen=True)
class DecisionItem:
    """Another decision this one stands in ``relation`` to."""

    type: int
    relation: int
    id: str
    hash: Optional[bytes]
    kind: str = field(default="decision", init=False)


@dataclass(frozen=True)
class Amount:
    """``number / 10**decimals`` of ``unit``. ``number`` is never negative: a direction is part of the
    action. ``str()`` writes it with all its decimals (``1250.00 EUR``)."""

    number: int
    decimals: int
    unit: str

    @property
    def money(self) -> bool:
        """Whether the unit is a currency (three capitals)."""
        return _CURRENCY.fullmatch(self.unit) is not None

    def __str__(self) -> str:
        digits = str(self.number).rjust(self.decimals + 1, "0")
        cut = len(digits) - self.decimals
        value = f"{digits[:cut]}.{digits[cut:]}" if self.decimals else digits
        return f"{value} {self.unit}"


@dataclass(frozen=True)
class DecidedAmount:
    """What the caller stated the amount of the decision to be. ``action`` says what the amount is of; it is
    not compared with the action of the record. ``amount`` is ``None`` for "no amount", which is not 0."""

    type: int
    action: str
    amount: Optional[Amount]
    kind: str = field(default="decided_amount", init=False)


@dataclass(frozen=True)
class UnreadItem:
    """An item whose type has no meaning here. ``kind`` is ``"must_refuse"`` (a critical type: the decision
    must be refused), ``"customer_box"`` (the customer's own types) or ``"unknown"`` (safe to pass over)."""

    type: int
    kind: str
    value: bytes


Item = Union[HeldItem, ReferenceItem, DecisionItem, DecidedAmount, UnreadItem]


@dataclass(frozen=True)
class DecodedItems:
    """A whole items body. ``unknown_item`` is ``True`` when it holds a critical type this reader does not
    know: the body is well formed, but no decision may be read from it."""

    items: tuple[Item, ...]
    unknown_item: bool
    items_hash: bytes
    critical_types: tuple[int, ...]

    @property
    def decided_amount(self) -> Optional[DecidedAmount]:
        """The decided amount, when the record states one."""
        return next((i for i in self.items if isinstance(i, DecidedAmount)), None)


@dataclass(frozen=True)
class ItemSecret:
    """What opens one held item: the item's index, its key and its proof salt."""

    position: int
    key: bytes = field(repr=False)
    salt: bytes = field(repr=False)


@dataclass(frozen=True)
class Requester:
    """Who asked for the decision."""

    kind: int
    id: str
    requester_hash: bytes


def _named(r: _FrameReader, raw: bytes) -> str:
    try:
        out = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CommitmentRefused(r.truncated) from None
    if not out:
        raise CommitmentRefused(r.truncated)
    return out


def _optional_hash(r: _FrameReader) -> Optional[bytes]:
    present = r.u8()
    if present > 1:
        raise CommitmentRefused("item_value")
    return r.take(32) if present else None


def currency_decimals(code: str) -> Optional[int]:
    """The decimals of a currency, ``None`` for a code that is not in this SDK's table."""
    return _DECIMALS.get(code)


def _amount(r: _FrameReader) -> Optional[Amount]:
    present = r.u8()
    if present > 1:
        raise CommitmentRefused("item_value")
    if not present:
        return None
    number, decimals = struct.unpack(">QB", r.take(9))
    a = Amount(number, decimals, _named(r, r.take(r.u8())))
    # One form of each value. A currency that is not in the table is refused last, by `decode_items`.
    if a.money:
        good = currency_decimals(a.unit) in (None, decimals)
    else:
        good = _UNIT.fullmatch(a.unit) is not None and (not decimals or number % 10 > 0)
    if not good or number > 2**63 - 1 or decimals > 18:
        raise CommitmentRefused("item_value")
    return a


def _item(kind: int, value: bytes) -> Item:
    # One name for every fault inside a value, a cut-off one included.
    r = _FrameReader(value, "item_value")
    item: Item
    if kind == _HELD:
        role, media, number, plain, stored = struct.unpack(">BHIII", r.take(15))
        item = HeldItem(
            kind, role, media, number, plain, stored, r.take(32), r.take(32)
        )
        if not role or not media or not plain or stored < _STORED_MIN_LEN:
            raise CommitmentRefused("item_value")
    elif kind == _REFERENCE:
        system = _named(r, r.take(r.u8()))
        item = ReferenceItem(kind, system, _named(r, r.take(r.u8())), _optional_hash(r))
    elif kind == _DECISION:
        relation = r.u8()
        if not relation:
            raise CommitmentRefused("item_value")
        item = DecisionItem(
            kind, relation, _named(r, r.take(r.u8())), _optional_hash(r)
        )
    elif kind == _DECIDED_AMOUNT:
        item = DecidedAmount(kind, _named(r, r.take(r.u8())), _amount(r))
    elif kind >= CRITICAL_TYPE_MIN:
        return UnreadItem(kind, "must_refuse", value)
    else:
        return UnreadItem(kind, "customer_box" if kind >> 12 == 4 else "unknown", value)
    r.done("item_value")
    return item


def decode_items(body: bytes) -> DecodedItems:
    """Strictly decode an items body: ``u8(1) ‖ salt[32] ‖ u8(count) ‖ count × (be16 type ‖ be16 length ‖
    value)``, 1 to 16 items in strictly rising ``type ‖ value`` order, 4096 bytes at most.

    At most one item is a decided amount (``amount_twice``). ``amount_currency_unknown`` says nothing
    against the record: its currency may be younger than this SDK. Show it as "not verified", never as
    forged.

    An unknown critical type does not fail the decode: it is reported in ``unknown_item``, and a reader of
    a decision must then refuse the decision (``unknown_item``)."""
    b = bytes(body)
    if len(b) > ITEMS_MAX_LEN:
        raise CommitmentRefused("items_too_long")
    r = _FrameReader(b, "items_truncated")
    if r.u8() != 1:
        raise CommitmentRefused("items_version")
    r.take(32)  # the salt: it only keeps the hash from being guessed
    count = r.u8()
    if not 1 <= count <= ITEMS_MAX_COUNT:
        raise CommitmentRefused("items_count")
    items: list[Item] = []
    last = b""
    for _ in range(count):
        head = r.take(2)
        value = r.take(int.from_bytes(r.take(2), "big"))
        items.append(_item(int.from_bytes(head, "big"), value))
        if head + value <= last:
            raise CommitmentRefused("items_order")
        last = head + value
    r.done("items_trailing")
    amounts = [i.amount for i in items if isinstance(i, DecidedAmount)]
    if len(amounts) > 1:
        raise CommitmentRefused("amount_twice")
    # Last, so that it is only said of a body without any other fault.
    for a in amounts:
        if a is not None and a.money and currency_decimals(a.unit) is None:
            raise CommitmentRefused("amount_currency_unknown", a.unit)
    critical = tuple(sorted({i.type for i in items if i.type >= CRITICAL_TYPE_MIN}))
    return DecodedItems(tuple(items), _unknown(critical), items_hash(b), critical)


def _unknown(critical_types: Any) -> bool:
    return any(t != _HELD for t in critical_types)


def decode_item_secrets(body: bytes, items: DecodedItems) -> tuple[ItemSecret, ...]:
    """Strictly decode the secrets body that belongs to ``items``: ``u8(1) ‖ u8(count) ‖ count × (u8
    position ‖ key[32] ‖ salt[32])``, exactly one entry for each held item, in item order."""
    r = _FrameReader(bytes(body), "secrets_truncated")
    if r.u8() != 1:
        raise CommitmentRefused("secrets_version")
    count = r.u8()
    if not 1 <= count <= ITEMS_MAX_COUNT:
        raise CommitmentRefused("secrets_count")
    out = tuple(ItemSecret(r.u8(), r.take(32), r.take(32)) for _ in range(count))
    r.done("secrets_trailing")
    held = [n for n, i in enumerate(items.items) if isinstance(i, HeldItem)]
    if [s.position for s in out] != held:
        raise CommitmentRefused("secrets_positions")
    return out


def decode_requester(body: bytes) -> Requester:
    """Strictly decode a requester body: ``u8(1) ‖ salt[32] ‖ u8(kind) ‖ id`` (the id runs to the end)."""
    b = bytes(body)
    r = _FrameReader(b, "requester_value")
    if r.u8() != 1:
        raise CommitmentRefused("requester_version")
    r.take(32)
    kind = r.u8()
    if not kind:
        raise CommitmentRefused("requester_value")
    return Requester(kind, _named(r, b[r.i :]), requester_hash(b))


def part_proof(salt: bytes, role: int, media: int, plain: bytes) -> bytes:
    """The proof of one message part: ``HMAC-SHA256(salt, "seam.part.v1" ‖ u8 role ‖ be16 media ‖ be32
    length ‖ plain)``. ``plain`` is 1 byte to 16 MiB."""
    if len(salt) != 32 or not 1 <= len(plain) <= _PART_MAX_LEN:
        raise ValueError(
            "a part proof needs a 32-byte salt and 1 byte to 16 MiB of text"
        )
    head = b"seam.part.v1" + struct.pack(">BHI", role, media, len(plain))
    return hmac.new(salt, head + plain, hashlib.sha256).digest()


def check_part_proof(item: HeldItem, salt: bytes, plain: bytes) -> bool:
    """Whether ``plain`` is the very text ``item`` was sealed with. Never raises: a salt that is not 32
    bytes, a text outside 1 byte to 16 MiB, or a role outside 0..0xFF or media outside 0..0xFFFF, is simply
    not it (audit 188 F8, audit 192 N2)."""
    if len(salt) != 32 or not 1 <= len(plain) <= _PART_MAX_LEN:
        return False
    if not (0 <= item.role <= 0xFF and 0 <= item.media <= 0xFFFF):
        return False
    if len(plain) != item.plain_length:
        return False
    made = part_proof(salt, item.role, item.media, plain)
    return hmac.compare_digest(made, item.proof)


# ── the two objects of a proof ─────────────────────────────────────────────


def _json_bytes(v: Any, form: str) -> bytes:
    if form == "bundle":
        if isinstance(v, str) and _LOWER_HEX.fullmatch(v):
            return bytes.fromhex(v)
    elif isinstance(v, list) and all(_whole(x, 255) for x in v):
        return bytes(v)
    raise CommitmentRefused("json_field", f"not bytes in the {form} form")


def _whole(v: Any, top: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= top


def read_content_objects(commitment: Any, form: str) -> dict:
    """The ``items`` and ``requester`` objects of a proof's commitment, those that are there, with their
    bytes decoded. ``form`` is ``"rest"`` (a byte member is an array of integers) or ``"bundle"`` (lowercase
    hex). ``null`` is not absence, and an unknown member inside is passed over."""
    if not isinstance(commitment, dict):
        raise CommitmentRefused("json_field", "the commitment is not an object")
    out: dict = {}
    for name in ("items", "requester"):
        if name not in commitment:
            continue
        given = commitment[name]
        if not isinstance(given, dict):
            raise CommitmentRefused("json_field", f"{name} is not an object")
        read: dict = {"digest": _json_bytes(given.get("digest"), form)}
        if name == "items":
            types = given.get("critical_types")
            if not isinstance(types, list) or not all(
                _whole(t, _U32_MAX) for t in types
            ):
                raise CommitmentRefused("json_field", "critical_types")
            read["critical_types"] = types
        if "raw" in given:
            read["raw"] = _json_bytes(given["raw"], form)
        out[name] = read
    return out


def check_content_fields(commitment: dict) -> tuple[str, bool]:
    """Check ``commitment["items"]`` and ``["requester"]`` (:func:`read_content_objects`'s form, bytes or
    hex) before their hashes are trusted. Returns the content state and whether a requester is named but
    not shown.

    The state is ``"complete"``, or ``"not_shown"`` when the items body is left out or a held part is named:
    a proof never carries a part's text. An unknown critical item type is a refusal, body or no body. A
    ``raw`` left out is a body not shown; a ``raw`` of ``None`` is no spelling of that (``json_field``)."""
    for name in ("items", "requester"):
        given = commitment.get(name)
        if isinstance(given, dict) and "raw" in given and given["raw"] is None:
            raise CommitmentRefused("json_field", f"{name}.raw is null")
    state = "complete"
    items = commitment.get("items")
    if items is not None:
        digest = _content_hash("items", items, items_hash(None))
        if digest == items_hash(None):
            raise CommitmentRefused("public_empty_field", "items")
        critical = tuple(items["critical_types"])
        _critical_types_slot(critical)
        if items.get("raw") is not None:
            body = decode_items(_bytes_or_hex(items["raw"]))
            if body.items_hash != digest:
                raise CommitmentRefused("items_hash_mismatch")
            if body.critical_types != critical:
                raise CommitmentRefused("critical_types_mismatch")
        if items.get("raw") is None or _HELD in critical:
            state = "not_shown"
    requester = commitment.get("requester")
    if requester is not None:
        digest = _content_hash("requester", requester, requester_hash(None))
        if digest == requester_hash(None):
            raise CommitmentRefused("public_empty_field", "requester")
        if requester.get("raw") is not None:
            if (
                decode_requester(_bytes_or_hex(requester["raw"])).requester_hash
                != digest
            ):
                raise CommitmentRefused("requester_hash_mismatch")
    if items is not None and _unknown(critical):
        raise CommitmentRefused("unknown_item")
    return state, requester is not None and requester.get("raw") is None
