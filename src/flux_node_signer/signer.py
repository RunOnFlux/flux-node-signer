"""What a delegate's tool does for the nodes it is named for.

An owner names a key for an outpoint as a delegate with one of two permissions:
start, which may start the node when it has left the list, or bind, which may set the
node's keys as well. This module makes the link by which a key asks for the bind
permission, reports from the chain where each outpoint stands, binds a node's keys
from the node's link, and starts a node that has left the list. It reaches no node: a
link is handed to it.

Binding starts nothing. A node whose keys are bound and which is not on the list is
started by its own machine when that is ready; a node that has been on the list and
left it is started by its owner or a delegate. A start is the version the chain takes
for the node: version 7 once keys are set for it, and until the identity enforcement
height version 6 for a node with none.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, replace
from enum import StrEnum

from .chain import Chain, NodeState
from .crypto import privkey_to_pubkey, verify_bare
from .exceptions import ValidationError
from .identity import (
    LABEL_PROOF,
    Basis,
    DelegateLink,
    KeysV7,
    NodeLink,
    Outpoint,
    Permission,
    StartV7,
    fingerprint,
    identity_digest,
    key_set_hash,
    txid,
)
from .transaction import FluxnodeStartTransaction


class Standing(StrEnum):
    """Where an outpoint stands for a delegate key."""

    #: The key is not a delegate of the outpoint.
    NOT_NAMED = "not-named"
    #: Named, and the outpoint has no identity key in force or pending.
    UNBOUND = "unbound"
    #: A keys transaction has set keys that the node's machine has not confirmed with
    #: yet.
    PENDING = "pending"
    #: An identity key is in force.
    BOUND = "bound"


@dataclass(frozen=True)
class Collateral:
    """What a transaction names for the collateral: its public key, or for a multisig
    collateral its redeem script."""

    pubkey: bytes | None = None
    redeem_script: bytes | None = None

    def __post_init__(self) -> None:
        if (self.pubkey is None) == (self.redeem_script is None):
            raise ValidationError(
                "a collateral is its public key or its redeem script, one of them"
            )


@dataclass(frozen=True)
class View:
    outpoint: str
    standing: Standing
    permission: str | None
    listed: bool
    address: str | None
    identity_key: str | None
    identity_fingerprint: str | None
    in_force_since: int
    pending_identity_key: str | None
    pending_since: int

    def json(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Signed:
    """What bind or start did for one node. `txid` is the transaction's id once it is
    built; `sent` says the network was given it. `version` is the transaction's, and
    `basis` a keys transaction's."""

    outpoint: str
    identity_fingerprint: str
    outcome: str
    version: int | None = None
    basis: str | None = None
    sign_height: int | None = None
    txid: str | None = None
    transaction: str | None = None
    sent: bool = False

    def json(self) -> dict:
        return asdict(self)


def delegate_link(delegate_privkey: bytes, outpoints: list[Outpoint]) -> DelegateLink:
    """The link a provider gives one owner: its delegate key and that owner's
    outpoints, for the owner's wallet to give the key the bind permission."""
    return DelegateLink.make(delegate_privkey, outpoints)


def _answers_for_identity(state: NodeState) -> None:
    """Binding and viewing read an outpoint's keys and delegates from the chain."""
    if not (state.identity_known and state.delegates_known):
        raise ValidationError(
            "the chain reached does not answer for node keys and delegates"
            " (getidentitykey, listfluxnodedelegates): reach a fluxd that does"
        )


def standing(state: NodeState, delegate_key: bytes) -> Standing:
    if state.permission_of(delegate_key) is None:
        return Standing.NOT_NAMED
    if state.pending_identity_key is not None:
        return Standing.PENDING
    if state.identity_key is not None:
        return Standing.BOUND
    return Standing.UNBOUND


async def view(
    chain: Chain, delegate_key: bytes, outpoints: list[Outpoint]
) -> list[View]:
    """Where each outpoint stands for the delegate key, read from the chain."""
    views = []
    for outpoint in outpoints:
        state = await chain.node_state(outpoint)
        _answers_for_identity(state)
        permission = state.permission_of(delegate_key)
        views.append(
            View(
                outpoint=str(outpoint),
                standing=standing(state, delegate_key),
                permission=permission.name.lower() if permission is not None else None,
                listed=state.listed,
                address=state.address,
                identity_key=state.identity_key.hex() if state.identity_key else None,
                identity_fingerprint=fingerprint(state.identity_key)
                if state.identity_key
                else None,
                in_force_since=state.in_force_since,
                pending_identity_key=(
                    state.pending_identity_key.hex()
                    if state.pending_identity_key
                    else None
                ),
                pending_since=state.pending_since,
            )
        )
    return views


def choose_basis(link: NodeLink, state: NodeState, chain_id: bytes) -> Basis:
    """The basis a keys transaction that sets the link's keys states. The chain
    refuses a false one.

    New: the outpoint is not listed and has never had an identity key. Vouched: the
    link's vouch is by the key the chain shows for the node, its identity key in force
    or otherwise a listed node's node key. Replaces: anything else, which is another
    machine taking the node over.
    """
    if state.identity_key is not None:
        vouched = link.vouched_by(state.identity_key, chain_id)
        return Basis.VOUCHED if vouched else Basis.REPLACES
    if state.listed:
        vouched = state.node_key is not None and link.vouched_by(
            state.node_key, chain_id
        )
        return Basis.VOUCHED if vouched else Basis.REPLACES
    return Basis.NEW


async def bind(
    chain: Chain,
    delegate_privkey: bytes,
    link: NodeLink,
    collateral: Collateral,
    *,
    send: bool = True,
    allow_replace: bool = False,
    now: int | None = None,
) -> Signed:
    """Bind the link's keys to its outpoint with a keys transaction the delegate key
    signs. It starts nothing: a node that is not on the list is started by its own
    machine once the keys are bound.

    Nothing is signed for a link whose proof fails, for an outpoint the key has no
    bind permission for, or for keys the chain already has in force or pending. A
    keys transaction that would replace the machine running a node is built only with
    `allow_replace`.
    """
    base = Signed(
        outpoint=str(link.outpoint), identity_fingerprint=link.fingerprint(), outcome=""
    )
    delegate_key = privkey_to_pubkey(delegate_privkey, compressed=True)
    state = await chain.node_state(link.outpoint)
    _answers_for_identity(state)
    chain_id = await chain.chain_id()
    if not link.proof_verifies(chain_id):
        return replace(
            base, outcome="refused: the link's proof does not verify on this chain"
        )
    if state.permission_of(delegate_key) != Permission.BIND:
        return replace(
            base, outcome="refused: the key has no bind permission for this outpoint"
        )
    if state.identity_key == link.identity_key:
        return replace(
            base,
            outcome="nothing to do: these keys are in force"
            + ("" if state.listed else "; start puts the node back in the start list"),
        )
    if state.pending_identity_key == link.identity_key:
        return replace(
            base,
            outcome="nothing to do: these keys are pending, and the node's machine"
            " starts and confirms with them",
        )

    basis = choose_basis(link, state, chain_id)
    base = replace(base, basis=basis.name.lower())
    if basis == Basis.REPLACES and not allow_replace:
        where = f" at {state.address}" if state.address else ""
        return replace(
            base,
            outcome=(
                f"refused: this would replace the machine now running the node{where};"
                " the link carries no vouch by the key the chain shows"
            ),
        )
    sign_height = await chain.height()
    transaction = KeysV7(
        outpoint=link.outpoint,
        sign_height=sign_height,
        sig_time=int(time.time()) if now is None else now,
        collateral_pubkey=collateral.pubkey,
        redeem_script=collateral.redeem_script,
        link=link,
        basis=basis,
        by_delegate=True,
    ).sign(delegate_privkey, chain_id)
    return await _built(chain, base, sign_height, transaction, txid(transaction), send)


async def _built(
    chain: Chain,
    base: Signed,
    sign_height: int | None,
    transaction: bytes,
    transaction_id: str,
    send: bool,
) -> Signed:
    built = replace(
        base,
        version=transaction[0],
        sign_height=sign_height,
        txid=transaction_id,
        transaction=transaction.hex(),
    )
    if not send:
        return replace(built, outcome="built")
    sent_txid = await chain.send(transaction)
    if sent_txid != built.txid:
        return replace(
            built, outcome=f"sent, but the network named it {sent_txid}", sent=True
        )
    return replace(built, outcome="sent", sent=True)


async def start(
    chain: Chain,
    delegate_privkey: bytes,
    outpoint: Outpoint,
    node_key: bytes,
    collateral: Collateral,
    *,
    send: bool = True,
    now: int | None = None,
) -> Signed:
    """Start a node that is off the list, by a start a delegate of the outpoint
    signs, whichever permission it has. The start carries no keys.

    With keys in force or pending for the outpoint the start is version 7, and
    `node_key` is the node key those keys were set with: for keys in force it is
    checked here against the proof on record, and the chain refuses any other. With no
    keys set the start is version 6, under `node_key`, which the chain takes until the
    identity enforcement height; from it the node's keys are bound first.

    A chain that does not answer for an outpoint's keys or delegates (a daemon from
    before node identity, or an API that passes neither call through) is taken to
    have none set: the start is version 6, built without those checks, and the chain
    judges it.
    """
    state = await chain.node_state(outpoint)
    held = state.identity_key or state.pending_identity_key
    base = Signed(
        outpoint=str(outpoint),
        identity_fingerprint=fingerprint(held) if held else "",
        outcome="",
    )
    signer = privkey_to_pubkey(delegate_privkey, compressed=True)
    if state.delegates_known and state.permission_of(signer) is None:
        return replace(base, outcome="refused: the key is no delegate of this outpoint")
    if state.listed:
        return replace(base, outcome="nothing to do: the node is on the list")
    sig_time = int(time.time()) if now is None else now
    if held is None:
        if state.identity_known and await chain.identity_enforced():
            return replace(
                base,
                outcome="refused: no keys are set for this outpoint, and from the"
                " enforcement height a node is started only once they are; bind them"
                " first",
            )
        legacy = FluxnodeStartTransaction(
            collateral_txhash=outpoint.txid,
            collateral_index=outpoint.n,
            collateral_pubkey=collateral.pubkey,
            collateral_redeemscript=collateral.redeem_script,
            fluxnode_pubkey=node_key,
            sig_time=sig_time,
        )
        legacy.sign(delegate_privkey)
        # A version 6 id leaves the signature out, and the transaction carries no
        # height it was signed at.
        return await _built(
            chain,
            base,
            None,
            bytes.fromhex(legacy.to_hex()),
            legacy.get_hash_hex(),
            send,
        )
    chain_id = await chain.chain_id()
    if state.identity_key is not None:
        if state.draw_key is None or state.identity_proof is None:
            return replace(
                base, outcome="refused: the chain gave no proof for the keys in force"
            )
        digest = identity_digest(
            LABEL_PROOF,
            chain_id,
            key_set_hash(outpoint, state.identity_key, state.draw_key, node_key),
        )
        if not verify_bare(digest, state.identity_proof, state.identity_key):
            return replace(
                base,
                outcome="refused: that is not the node key of the node's keys in force",
            )
    sign_height = await chain.height()
    transaction = StartV7(
        outpoint=outpoint,
        node_key=node_key,
        sign_height=sign_height,
        sig_time=sig_time,
        collateral_pubkey=collateral.pubkey,
        redeem_script=collateral.redeem_script,
        by_delegate=True,
    ).sign(delegate_privkey, chain_id)
    return await _built(chain, base, sign_height, transaction, txid(transaction), send)
