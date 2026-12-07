"""The node-identity formats of a version 7 fluxnode transaction.

Everything here is bytes and signatures: a node's link and its checks, a delegate
link, the delegates record, and the version 7 keys, start and delegate transactions.
Nothing reads a chain or a file. Integers are little-endian; a txid in text is its
hash's bytes reversed.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from enum import IntEnum

from coincurve import PublicKey

from .crypto import (
    hash256,
    privkey_to_pubkey,
    sha256,
    sign_bare,
    sign_compact,
    verify_bare,
)
from .exceptions import ValidationError

NODE_TX_VERSION = 7
START_TX_TYPE = 2
DELEGATE_TX_TYPE = 18
KEYS_TX_TYPE = 19

TYPE_NORMAL_BIT = 0x0001
TYPE_P2SH_BIT = 0x0002
FEATURE_DELEGATES_BIT = 0x0100
FEATURE_IDENTITY_BIT = 0x0200

LABEL_PROOF = b"FLUXPOP1"
LABEL_VOUCH = b"FLUXLNK1"
LABEL_KEYS = b"FLUXKEY1"
LABEL_START = b"FLUXSTR1"
LABEL_DELEGATE = b"FLUXDLG1"
LABEL_DELEGATE_LINK = b"FLUXBND1"

NODE_LINK_PREFIX = "FLUXID1"
DELEGATE_LINK_PREFIX = "FLUXBND1"

DELEGATES_RECORD_VERSION = 2
DELEGATES_UPDATE = 1
MAX_DELEGATES = 4

_HEX = re.compile(r"[0-9a-f]*")
_OUTPOINT = re.compile(r"([0-9a-f]{64}):(0|[1-9][0-9]{0,9})")


class Basis(IntEnum):
    """What a keys transaction says of the keys it sets. The chain refuses a false
    one."""

    NEW = 1
    VOUCHED = 2
    REPLACES = 3


class Permission(IntEnum):
    """What a delegate may sign for a node: a start, or with bind a keys transaction
    as well."""

    START = 0
    BIND = 1


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def var_bytes(data: bytes) -> bytes:
    return compact_size(len(data)) + data


def _hex(text: str, length: int, what: str) -> bytes:
    if len(text) != length or not _HEX.fullmatch(text):
        raise ValidationError(f"{what} is not {length} lower-case hex characters")
    return bytes.fromhex(text)


def _point(key: bytes, what: str, *, compressed_only: bool = True) -> bytes:
    """The key, once it is known to be a point on the curve in an accepted form."""
    lengths = (33,) if compressed_only else (33, 65)
    if len(key) not in lengths:
        raise ValidationError(f"{what} is {len(key)} bytes")
    try:
        PublicKey(key)
    except ValueError as e:
        raise ValidationError(f"{what} is not a point on the curve") from e
    return key


@dataclass(frozen=True, order=True)
class Outpoint:
    txid: str
    n: int

    def __post_init__(self) -> None:
        _hex(self.txid, 64, "an outpoint's txid")
        if not 0 <= self.n <= 0xFFFFFFFF:
            raise ValidationError(
                f"an outpoint's output number {self.n} is out of range"
            )

    @classmethod
    def parse(cls, text: str) -> Outpoint:
        match = _OUTPOINT.fullmatch(text)
        if not match or int(match.group(2)) > 0xFFFFFFFF:
            raise ValidationError(f"not an outpoint: {text!r}")
        return cls(match.group(1), int(match.group(2)))

    def serialize(self) -> bytes:
        return bytes.fromhex(self.txid)[::-1] + struct.pack("<I", self.n)

    def __str__(self) -> str:
        return f"{self.txid}:{self.n}"


def identity_digest(label: bytes, chain: bytes, hashed: bytes) -> bytes:
    """What an identity signature is over: the use's eight-byte label, the chain, then a
    32-byte hash. The chain is the 32 bytes fluxd gives as `chain_id`, in the order they
    are signed: a signature is of one chain and is refused on every other."""
    if len(label) != 8 or len(chain) != 32 or len(hashed) != 32:
        raise ValueError("a label is 8 bytes, a chain 32 and a hash 32")
    return hash256(label + chain + hashed)


def delegate_link_digest(hashed: bytes) -> bytes:
    """What a delegate link's proof is over. A link is read by an owner's wallet and by
    no chain: it names the outpoints it is for, and no chain."""
    if len(hashed) != 32:
        raise ValueError("a hash is 32 bytes")
    return hash256(LABEL_DELEGATE_LINK + hashed)


def key_set_hash(
    outpoint: Outpoint, identity_key: bytes, draw_key: bytes, node_key: bytes
) -> bytes:
    return hash256(outpoint.serialize() + identity_key + draw_key + var_bytes(node_key))


def fingerprint(key: bytes) -> str:
    """The first sixteen bytes of the key's SHA-256, as eight groups of four hex
    characters."""
    digest = sha256(key)[:16].hex()
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


@dataclass(frozen=True)
class NodeLink:
    """A node's three public keys for an outpoint, with the proof that its identity
    key is held and, from a machine already running the node, a vouch by the key the
    chain shows."""

    outpoint: Outpoint
    identity_key: bytes
    proof: bytes
    draw_key: bytes
    node_key: bytes
    vouch: bytes | None = None

    def __post_init__(self) -> None:
        _point(self.identity_key, "the identity key")
        _point(self.draw_key, "the draw key")
        _point(self.node_key, "the node key", compressed_only=False)
        if len(self.proof) != 64:
            raise ValidationError("the proof is not 64 bytes")
        if self.vouch is not None and len(self.vouch) != 64:
            raise ValidationError("the vouch is not 64 bytes")

    @classmethod
    def parse(cls, line: str) -> NodeLink:
        """Read the one-line form. Anything but an exact link is refused."""
        parts = line.split(" ")
        if len(parts) not in (6, 7) or parts[0] != NODE_LINK_PREFIX:
            raise ValidationError("not a node's link")
        node_key_hex = parts[5]
        return cls(
            Outpoint.parse(parts[1]),
            _hex(parts[2], 66, "the identity key"),
            _hex(parts[3], 128, "the proof"),
            _hex(parts[4], 66, "the draw key"),
            _hex(node_key_hex, 130 if len(node_key_hex) == 130 else 66, "the node key"),
            _hex(parts[6], 128, "the vouch") if len(parts) == 7 else None,
        )

    @classmethod
    def from_fields(cls, fields: dict[str, str]) -> NodeLink:
        """Read the by-field form, as fluxd's getfluxnodestatus gives it in
        identity_link."""
        allowed = {"outpoint", "identitykey", "proof", "drawkey", "nodekey", "vouch"}
        if not allowed - {"vouch"} <= fields.keys() <= allowed:
            raise ValidationError("not a node's link")
        line = " ".join(
            [NODE_LINK_PREFIX]
            + [
                fields[k]
                for k in ("outpoint", "identitykey", "proof", "drawkey", "nodekey")
            ]
            + ([fields["vouch"]] if "vouch" in fields else [])
        )
        return cls.parse(line)

    def line(self) -> str:
        parts = [
            NODE_LINK_PREFIX,
            str(self.outpoint),
            self.identity_key.hex(),
            self.proof.hex(),
            self.draw_key.hex(),
            self.node_key.hex(),
        ]
        if self.vouch is not None:
            parts.append(self.vouch.hex())
        return " ".join(parts)

    def key_set_hash(self) -> bytes:
        return key_set_hash(
            self.outpoint, self.identity_key, self.draw_key, self.node_key
        )

    def proof_verifies(self, chain: bytes) -> bool:
        """Whether the identity key signed this outpoint and these three keys on
        `chain`."""
        return verify_bare(
            identity_digest(LABEL_PROOF, chain, self.key_set_hash()),
            self.proof,
            self.identity_key,
        )

    def vouched_by(self, key: bytes, chain: bytes) -> bool:
        """Whether the link carries a vouch that `key` signed on `chain`."""
        return self.vouch is not None and verify_bare(
            identity_digest(LABEL_VOUCH, chain, self.key_set_hash()), self.vouch, key
        )

    def fingerprint(self) -> str:
        return fingerprint(self.identity_key)


def delegate_link_hash(delegate_key: bytes, outpoints: list[Outpoint]) -> bytes:
    return hash256(
        delegate_key
        + compact_size(len(outpoints))
        + b"".join(o.serialize() for o in outpoints)
    )


@dataclass(frozen=True)
class DelegateLink:
    """A delegate key and the outpoints it asks to be given the bind permission for,
    signed by that key. An owner's wallet reads it; the chain never sees it."""

    delegate_key: bytes
    proof: bytes
    outpoints: tuple[Outpoint, ...]

    def __post_init__(self) -> None:
        _point(self.delegate_key, "the delegate key")
        if len(self.proof) != 64:
            raise ValidationError("the proof is not 64 bytes")
        if not self.outpoints:
            raise ValidationError("a delegate link names at least one outpoint")
        if len(set(self.outpoints)) != len(self.outpoints):
            raise ValidationError("a delegate link names an outpoint twice")

    @classmethod
    def make(cls, delegate_privkey: bytes, outpoints: list[Outpoint]) -> DelegateLink:
        delegate_key = privkey_to_pubkey(delegate_privkey, compressed=True)
        digest = delegate_link_digest(delegate_link_hash(delegate_key, outpoints))
        return cls(delegate_key, sign_bare(digest, delegate_privkey), tuple(outpoints))

    @classmethod
    def parse(cls, line: str) -> DelegateLink:
        parts = line.split(" ")
        if len(parts) < 4 or parts[0] != DELEGATE_LINK_PREFIX:
            raise ValidationError("not a delegate link")
        return cls(
            _hex(parts[1], 66, "the delegate key"),
            _hex(parts[2], 128, "the proof"),
            tuple(Outpoint.parse(p) for p in parts[3:]),
        )

    @classmethod
    def from_fields(cls, fields: dict) -> DelegateLink:
        if fields.keys() - {"fingerprint"} != {"delegatekey", "proof", "outpoints"}:
            raise ValidationError("not a delegate link")
        return cls.parse(
            " ".join(
                [
                    DELEGATE_LINK_PREFIX,
                    fields["delegatekey"],
                    fields["proof"],
                    *fields["outpoints"],
                ]
            )
        )

    def line(self) -> str:
        return " ".join(
            [
                DELEGATE_LINK_PREFIX,
                self.delegate_key.hex(),
                self.proof.hex(),
                *map(str, self.outpoints),
            ]
        )

    def fields(self) -> dict:
        return {
            "delegatekey": self.delegate_key.hex(),
            "fingerprint": self.fingerprint(),
            "proof": self.proof.hex(),
            "outpoints": [str(o) for o in self.outpoints],
        }

    def proof_verifies(self) -> bool:
        digest = delegate_link_digest(
            delegate_link_hash(self.delegate_key, list(self.outpoints))
        )
        return verify_bare(digest, self.proof, self.delegate_key)

    def fingerprint(self) -> str:
        return fingerprint(self.delegate_key)


@dataclass(frozen=True)
class Delegate:
    key: bytes
    permission: Permission

    def __post_init__(self) -> None:
        _point(self.key, "a delegate key")


def delegates_record(delegates: list[Delegate]) -> bytes:
    """The record that sets an outpoint's whole set of delegates; none removes them
    all."""
    if len(delegates) > MAX_DELEGATES:
        raise ValidationError(f"an outpoint has at most {MAX_DELEGATES} delegates")
    return (
        struct.pack("<bb", DELEGATES_RECORD_VERSION, DELEGATES_UPDATE)
        + compact_size(len(delegates))
        + b"".join(var_bytes(d.key) for d in delegates)
        + var_bytes(bytes(d.permission for d in delegates))
    )


def delegates_hash(delegates: list[Delegate]) -> bytes:
    """The hash a transaction names for the set it replaces. An outpoint with no
    delegates is named by 32 zero bytes, not by this hash of an empty set."""
    return hash256(
        compact_size(len(delegates))
        + b"".join(var_bytes(d.key) + bytes([d.permission]) for d in delegates)
    )


NO_DELEGATES = bytes(32)


def _collateral_flags(redeem_script: bytes | None) -> int:
    return TYPE_P2SH_BIT if redeem_script is not None else TYPE_NORMAL_BIT


def _signed(unsigned: bytes, label: bytes, privkey: bytes, chain: bytes) -> bytes:
    signature = sign_compact(
        identity_digest(label, chain, hash256(unsigned)), privkey, compressed=True
    )
    return unsigned + var_bytes(signature)


def txid(transaction: bytes) -> str:
    """A version 7 transaction's id covers all of it, the signature included."""
    return hash256(transaction)[::-1].hex()


def _head(tx_type: int, flags: int, sign_height: int) -> bytes:
    return struct.pack("<IbII", NODE_TX_VERSION, tx_type, flags, sign_height)


def _one_owner(collateral_pubkey: bytes | None, redeem_script: bytes | None) -> None:
    if (collateral_pubkey is None) == (redeem_script is None):
        raise ValidationError(
            "a transaction names the collateral's key or its redeem script, one of them"
        )


@dataclass(frozen=True)
class KeysV7:
    """A keys transaction: it sets a node's keys from the node's link, or with no
    link cancels the keys that are pending. It starts nothing.

    For an ordinary collateral `collateral_pubkey` is the collateral's key; for a
    multisig one `redeem_script` is its script. `by_delegate` says a delegate with
    the bind permission signs in the owner's place; only the owner cancels.
    """

    outpoint: Outpoint
    sign_height: int
    sig_time: int
    collateral_pubkey: bytes | None = None
    redeem_script: bytes | None = None
    link: NodeLink | None = None
    basis: Basis = Basis.NEW
    by_delegate: bool = False

    def __post_init__(self) -> None:
        _one_owner(self.collateral_pubkey, self.redeem_script)
        if self.link is None:
            if self.by_delegate:
                raise ValidationError("only the owner cancels pending keys")
            return
        if self.link.outpoint != self.outpoint:
            raise ValidationError("the link is for another outpoint")
        if self.basis == Basis.VOUCHED and self.link.vouch is None:
            raise ValidationError("vouched keys need the link's vouch")

    def unsigned(self) -> bytes:
        flags = _collateral_flags(self.redeem_script)
        if self.by_delegate:
            flags |= FEATURE_DELEGATES_BIT
        node_key = b""
        identity = b""
        if self.link is not None:
            flags |= FEATURE_IDENTITY_BIT
            node_key = var_bytes(self.link.node_key)
            identity = (
                self.link.identity_key
                + self.link.proof
                + self.link.draw_key
                + bytes([self.basis])
            )
            if self.basis == Basis.VOUCHED:
                assert self.link.vouch is not None
                identity += self.link.vouch
        return (
            _head(KEYS_TX_TYPE, flags, self.sign_height)
            + self.outpoint.serialize()
            + (
                var_bytes(self.collateral_pubkey)
                if self.collateral_pubkey is not None
                else b""
            )
            + node_key
            + (var_bytes(self.redeem_script) if self.redeem_script is not None else b"")
            + struct.pack("<I", self.sig_time)
            + identity
        )

    def sign(self, privkey: bytes, chain: bytes) -> bytes:
        """The transaction, signed for `chain` (fluxd's `chain_id`)."""
        return _signed(self.unsigned(), LABEL_KEYS, privkey, chain)


@dataclass(frozen=True)
class StartV7:
    """A version 7 start: it puts a node that is off the list in the start list, and
    carries no keys.

    `node_key` is the node key the node's keys were set with. For an ordinary
    collateral `collateral_pubkey` is the collateral's key; for a multisig one
    `redeem_script` is its script. `by_delegate` says a delegate of the outpoint
    signs in the owner's place.
    """

    outpoint: Outpoint
    node_key: bytes
    sign_height: int
    sig_time: int
    collateral_pubkey: bytes | None = None
    redeem_script: bytes | None = None
    by_delegate: bool = False

    def __post_init__(self) -> None:
        _one_owner(self.collateral_pubkey, self.redeem_script)

    def unsigned(self) -> bytes:
        flags = _collateral_flags(self.redeem_script)
        if self.by_delegate:
            flags |= FEATURE_DELEGATES_BIT
        return (
            _head(START_TX_TYPE, flags, self.sign_height)
            + self.outpoint.serialize()
            + (
                var_bytes(self.collateral_pubkey)
                if self.collateral_pubkey is not None
                else b""
            )
            + var_bytes(self.node_key)
            + (var_bytes(self.redeem_script) if self.redeem_script is not None else b"")
            + struct.pack("<I", self.sig_time)
        )

    def sign(self, privkey: bytes, chain: bytes) -> bytes:
        """The transaction, signed for `chain` (fluxd's `chain_id`)."""
        return _signed(self.unsigned(), LABEL_START, privkey, chain)


@dataclass(frozen=True)
class DelegateTxV7:
    """A delegate transaction: the collateral's owner sets the outpoint's whole set of
    delegates, naming the set it replaces (NO_DELEGATES when the outpoint has none)."""

    outpoint: Outpoint
    sign_height: int
    sig_time: int
    delegates: list[Delegate] = field(default_factory=list)
    replaces: bytes = NO_DELEGATES
    collateral_pubkey: bytes | None = None
    redeem_script: bytes | None = None

    def __post_init__(self) -> None:
        _one_owner(self.collateral_pubkey, self.redeem_script)
        if len(self.replaces) != 32:
            raise ValidationError("the hash of the set replaced is 32 bytes")

    def unsigned(self) -> bytes:
        collateral = (
            self.redeem_script
            if self.redeem_script is not None
            else self.collateral_pubkey
        )
        assert collateral is not None
        return (
            _head(
                DELEGATE_TX_TYPE,
                _collateral_flags(self.redeem_script),
                self.sign_height,
            )
            + self.outpoint.serialize()
            + var_bytes(collateral)
            + struct.pack("<I", self.sig_time)
            + delegates_record(self.delegates)
            + self.replaces
        )

    def sign(self, privkey: bytes, chain: bytes) -> bytes:
        """The transaction, signed for `chain` (fluxd's `chain_id`)."""
        return _signed(self.unsigned(), LABEL_DELEGATE, privkey, chain)
