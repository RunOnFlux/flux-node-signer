"""What the signer reads from the chain, and how it sends to it.

Nothing a chain answers is trusted for what gets signed: a wrong list gives a keys
transaction whose basis the chain refuses, and wrong delegates give a transaction
that names a set the outpoint does not have.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from .exceptions import ValidationError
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

    def permission_of(self, key: bytes) -> Permission | None:
        return next((d.permission for d in self.delegates if d.key == key), None)


def node_state(
    outpoint: Outpoint,
    listed: dict[str, Any] | None,
    identity: dict[str, Any],
    delegates: dict[str, Any],
) -> NodeState:
    """Put together fluxd's answers for one outpoint: its row of listfluxnodes (None
    when it is not listed), getidentitykey and listfluxnodedelegates."""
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
        pending_identity_key=_key(row.get("identity_pending_pubkey")),
        pending_since=int(row.get("identity_pending_since") or 0),
        delegates=[
            Delegate(bytes.fromhex(k), _PERMISSIONS[p])
            for k, p in zip(keys, permissions, strict=True)
        ],
    )


class Chain(Protocol):
    async def height(self) -> int: ...

    async def node_state(self, outpoint: Outpoint) -> NodeState: ...

    async def identity_enforced(self) -> bool:
        """Whether the next block is at or above the identity enforcement height, from
        which a node with no keys set is not started."""
        ...

    async def send(self, transaction: bytes) -> str:
        """Hand a signed transaction to the network; returns its id."""
        ...


class RpcChain:
    """A fluxd reached over its JSON-RPC."""

    def __init__(self, rpc: FluxRPCClient) -> None:
        self.rpc = rpc

    async def height(self) -> int:
        return int(await self.rpc.call("getblockcount"))

    async def node_state(self, outpoint: Outpoint) -> NodeState:
        rows = await self.rpc.call("listfluxnodes", outpoint.txid)
        listed = next(
            (
                row
                for row in rows
                if row.get("txhash") == outpoint.txid
                and int(row.get("outidx", -1)) == outpoint.n
            ),
            None,
        )
        identity = await self.rpc.call("getidentitykey", outpoint.txid, outpoint.n)
        delegates = await self.rpc.call(
            "listfluxnodedelegates", outpoint.txid, str(outpoint.n)
        )
        return node_state(outpoint, listed, identity, delegates)

    async def identity_enforced(self) -> bool:
        info = await self.rpc.call("getblockchaininfo")
        enforced_at = int(
            (info.get("identity_enforcement") or {}).get("enforcement_height") or 0
        )
        return enforced_at > 0 and int(info["blocks"]) + 1 >= enforced_at

    async def send(self, transaction: bytes) -> str:
        return await self.rpc.call("sendrawtransaction", transaction.hex())
