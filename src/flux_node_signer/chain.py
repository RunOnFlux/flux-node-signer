"""What the signer reads from the chain, and how it sends to it.

Nothing a chain answers is trusted for what gets signed: a wrong list gives a keys
transaction whose basis the chain refuses, and wrong delegates give a transaction
that names a set the outpoint does not have.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .api_client import FluxAPIClient
from .exceptions import NotOffered, ValidationError
from .identity import Delegate, Outpoint, Permission
from .rpc_client import FluxRPCClient

_PERMISSIONS = {"start": Permission.START, "bind": Permission.BIND}


def _key(value: Any) -> bytes | None:
    return bytes.fromhex(value) if isinstance(value, str) and value else None


@dataclass(frozen=True)
class NodeState:
    """The chain's record of one outpoint."""

    outpoint: Outpoint
    #: On the node list (confirmed).
    listed: bool = False
    #: Where the list says the node answers.
    address: str | None = None
    #: The list's `pubkey`: the node key of the machine running the node.
    node_key: bytes | None = None
    #: The identity key and draw key in force, and the height they have been since.
    identity_key: bytes | None = None
    draw_key: bytes | None = None
    in_force_since: int = 0
    #: The proof the keys in force were set with: it covers their node key.
    identity_proof: bytes | None = None
    #: A pair a keys transaction has set, which the node's machine has not confirmed
    #: with yet.
    pending_identity_key: bytes | None = None
    pending_since: int = 0
    delegates: list[Delegate] = field(default_factory=list)
    #: What the outpoint's transactions name for its collateral, from
    #: getidentitystate: the public key, or a multisig's redeem script. None where the
    #: chain has neither.
    collateral_pubkey: bytes | None = None
    collateral_redeem_script: bytes | None = None
    #: Whether the chain reached answers for the outpoint's keys and for its delegates.
    #: A daemon from before node identity, and an API that does not pass the calls
    #: through, answer for neither.
    identity_known: bool = True
    delegates_known: bool = True

    def permission_of(self, key: bytes) -> Permission | None:
        return next((d.permission for d in self.delegates if d.key == key), None)


def node_state(
    outpoint: Outpoint,
    listed: dict[str, Any] | None,
    identity: dict[str, Any] | None,
    delegates: dict[str, Any] | None,
    keys_state: dict[str, Any] | None = None,
) -> NodeState:
    """Put together fluxd's answers for one outpoint: its row of listfluxnodes (None
    when it is not listed), getidentitykey and listfluxnodedelegates (each None when
    the chain reached does not offer the call), and getidentitystate (None when not
    offered). A pending pair is getidentitystate's, which gives it for an outpoint that
    has never been listed; without it, the list's row's."""
    identity_known, delegates_known = identity is not None, delegates is not None
    identity, delegates = identity or {}, delegates or {}
    pending = keys_state if keys_state is not None else (listed or {})
    keys = delegates.get("delegate_keys") or []
    permissions = delegates.get("permissions") or ["start"] * len(keys)
    if len(permissions) != len(keys) or any(p not in _PERMISSIONS for p in permissions):
        raise ValidationError(
            f"the delegates of {outpoint} have no permission for every key"
        )
    row = listed or {}
    return NodeState(
        outpoint=outpoint,
        listed=listed is not None,
        address=row.get("ip") or None,
        node_key=_key(row.get("pubkey")),
        identity_key=_key(identity.get("identity_pubkey")),
        draw_key=_key(identity.get("draw_pubkey")),
        in_force_since=int(identity.get("in_force_since") or 0),
        identity_proof=_key(identity.get("identity_proof")),
        pending_identity_key=_key(pending.get("identity_pending_pubkey")),
        pending_since=int(pending.get("identity_pending_since") or 0),
        delegates=[
            Delegate(bytes.fromhex(k), _PERMISSIONS[p])
            for k, p in zip(keys, permissions, strict=True)
        ],
        identity_known=identity_known,
        delegates_known=delegates_known,
        collateral_pubkey=_key((keys_state or {}).get("collateral_pubkey")),
        collateral_redeem_script=_key((keys_state or {}).get("redeem_script")),
    )


class Chain(Protocol):
    async def height(self) -> int: ...

    async def chain_id(self) -> bytes:
        """The 32 bytes that name the chain in every identity signature, as its fluxd
        gives them."""
        ...

    async def node_state(self, outpoint: Outpoint) -> NodeState: ...

    async def identity_enforced(self) -> bool:
        """Whether the next block is at or above the identity enforcement height, from
        which a node with no keys set is not started."""
        ...

    async def send(self, transaction: bytes) -> str:
        """Hand a signed transaction to the network; returns its id."""
        ...


def _row_of(rows: list[dict[str, Any]], outpoint: Outpoint) -> dict[str, Any] | None:
    return next(
        (
            row
            for row in rows
            if row.get("txhash") == outpoint.txid
            and int(row.get("outidx", -1)) == outpoint.n
        ),
        None,
    )


def _chain_id(info: dict[str, Any]) -> bytes:
    """getblockchaininfo's `chain_id`. A daemon that gives none signs and checks
    nothing this program makes."""
    text = info.get("chain_id")
    try:
        chain = bytes.fromhex(text) if isinstance(text, str) else b""
    except ValueError:
        chain = b""
    if len(chain) != 32:
        raise ValidationError(
            "the daemon reached does not name its chain (chain_id in"
            " getblockchaininfo): it is older than the signatures this program makes"
        )
    return chain


def _enforced(info: dict[str, Any]) -> bool:
    enforced_at = int(
        (info.get("identity_enforcement") or {}).get("enforcement_height") or 0
    )
    return enforced_at > 0 and int(info["blocks"]) + 1 >= enforced_at


async def _or_not_offered(call: Any) -> dict[str, Any] | None:
    try:
        return await call
    except NotOffered:
        return None


# How many times a state is read before the chain is said to be moving at every read.
_STATE_READS = 4


async def _of_one_block(
    tip: Callable[[], Awaitable[Any]], read: Callable[[], Awaitable[NodeState]]
) -> NodeState:
    """A node's state as `read` puts it together from several calls, taken again while
    the chain's tip is another after the calls than before them: a block that lands
    between two of them leaves an answer that is no one block's."""
    before = await tip()
    for _ in range(_STATE_READS):
        state = await read()
        after = await tip()
        if after == before:
            return state
        before = after
    raise ValidationError(
        f"a block came between the calls at each of {_STATE_READS} reads of a node's"
        " state: the chain reached is not at rest"
    )


class RpcChain:
    """A fluxd reached over its JSON-RPC."""

    def __init__(self, rpc: FluxRPCClient) -> None:
        self.rpc = rpc

    async def height(self) -> int:
        return int(await self.rpc.call("getblockcount"))

    async def node_state(self, outpoint: Outpoint) -> NodeState:
        return await _of_one_block(
            lambda: self.rpc.call("getbestblockhash"),
            lambda: self._node_state(outpoint),
        )

    async def _node_state(self, outpoint: Outpoint) -> NodeState:
        rows = await self.rpc.call("listfluxnodes", outpoint.txid)
        identity = await _or_not_offered(
            self.rpc.call("getidentitykey", outpoint.txid, outpoint.n)
        )
        delegates = await _or_not_offered(
            self.rpc.call("listfluxnodedelegates", outpoint.txid, str(outpoint.n))
        )
        keys_state = await _or_not_offered(
            self.rpc.call("getidentitystate", outpoint.txid, outpoint.n)
        )
        return node_state(
            outpoint, _row_of(rows, outpoint), identity, delegates, keys_state
        )

    async def identity_enforced(self) -> bool:
        return _enforced(await self.rpc.call("getblockchaininfo"))

    async def chain_id(self) -> bytes:
        return _chain_id(await self.rpc.call("getblockchaininfo"))

    async def send(self, transaction: bytes) -> str:
        return await self.rpc.call("sendrawtransaction", transaction.hex())


class ApiChain:
    """The network reached through a FluxOS API, which passes daemon calls through:
    `/daemon/getidentitykey/<txid>/<n>`, `/daemon/getidentitystate/<txid>/<n>` and
    `/daemon/listfluxnodedelegates/<txid>/<n>` where it offers them."""

    def __init__(self, api: FluxAPIClient) -> None:
        self.api = api

    async def height(self) -> int:
        return int(await self.api.daemon("getblockcount"))

    async def node_state(self, outpoint: Outpoint) -> NodeState:
        return await _of_one_block(
            lambda: self.api.daemon("getbestblockhash"),
            lambda: self._node_state(outpoint),
        )

    async def _node_state(self, outpoint: Outpoint) -> NodeState:
        rows = await self.api.list_fluxnodes(outpoint.txid)
        identity = await _or_not_offered(
            self.api.daemon("getidentitykey", outpoint.txid, outpoint.n)
        )
        delegates = await _or_not_offered(
            self.api.daemon("listfluxnodedelegates", outpoint.txid, outpoint.n)
        )
        keys_state = await _or_not_offered(
            self.api.daemon("getidentitystate", outpoint.txid, outpoint.n)
        )
        return node_state(
            outpoint, _row_of(rows or [], outpoint), identity, delegates, keys_state
        )

    async def identity_enforced(self) -> bool:
        return _enforced(await self.api.get_blockchain_info())

    async def chain_id(self) -> bytes:
        return _chain_id(await self.api.get_blockchain_info())

    async def send(self, transaction: bytes) -> str:
        return await self.api.send_raw_transaction(transaction.hex())
