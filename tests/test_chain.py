"""The two ways the chain is reached, against a daemon and an API that answer from a
table, with the node identity calls and without them."""

import hashlib
from collections.abc import Callable
from typing import cast

import pytest

from flux_node_signer.api_client import FluxAPIClient
from flux_node_signer.chain import ApiChain, RpcChain
from flux_node_signer.exceptions import NotOffered, ValidationError
from flux_node_signer.identity import Outpoint, Permission
from flux_node_signer.rpc_client import FluxRPCClient
from flux_node_signer.signer import Collateral, bind, start, view
from flux_node_signer.transaction import FluxnodeStartTransaction

from .test_signer import BINDER, CHAIN, COLLATERAL, NOW, STARTER, link, public

OUTPOINT = Outpoint(hashlib.sha256(b"signer outpoint").hexdigest(), 3)
ROW = {"txhash": OUTPOINT.txid, "outidx": str(OUTPOINT.n), "ip": "25.209.0.10:16127"}
IDENTITY = {
    "identity_pubkey": public("a identity").hex(),
    "draw_pubkey": public("a draw").hex(),
    "identity_proof": link("a").proof.hex(),
    "in_force_since": 431,
}
DELEGATES = {
    "delegate_keys": [public("signer start delegate").hex()],
    "permissions": ["start"],
}


class Daemon:
    """fluxd's answers. One from before node identity has no getidentitykey and, here,
    no listfluxnodedelegates."""

    def __init__(
        self,
        *,
        identity_calls: bool,
        listed: bool = False,
        keys_state: dict | None = None,
    ) -> None:
        self.identity_calls = identity_calls
        self.listed = listed
        # getidentitystate's answer; an API does not pass it through.
        self.keys_state = keys_state or {}
        self.sent: list[str] = []
        self.asked: list[str] = []
        # A block that lands as this call is answered: the call is answered from
        # before it, every later one from after it, where `lands` has changed this
        # daemon.
        self.block_at: str | None = None
        self.lands: Callable[[Daemon], None] | None = None
        self.tip = 450
        self.in_force = True

    def answer(self, call: str) -> object:
        try:
            return self._answer(call)
        finally:
            if call == self.block_at and self.lands is not None:
                lands, self.lands = self.lands, None
                self.tip += 1
                lands(self)

    def _answer(self, call: str) -> object:
        self.asked.append(call)
        if call == "getbestblockhash":
            return hashlib.sha256(str(self.tip).encode()).hexdigest()
        if call in ("getidentitykey", "listfluxnodedelegates", "getidentitystate"):
            if not self.identity_calls:
                raise NotOffered(call)
            if call == "getidentitystate":
                return self.keys_state
            if call == "getidentitykey":
                return IDENTITY if self.in_force else {}
            return DELEGATES
        if call in ("listfluxnodes", "viewdeterministicfluxnodelist"):
            return [ROW] if self.listed else []
        if call == "getblockcount":
            return 450
        if call == "getblockchaininfo":
            info: dict = {"blocks": 450}
            if self.identity_calls:
                info["identity_enforcement"] = {"enforcement_height": 0}
                info["chain_id"] = CHAIN.hex()
            return info
        raise AssertionError(call)


class Rpc:
    def __init__(self, daemon: Daemon) -> None:
        self.daemon = daemon

    async def call(self, method: str, *params: object) -> object:
        if method == "sendrawtransaction":
            self.daemon.sent.append(str(params[0]))
            return "sent"
        return self.daemon.answer(method)


class Api:
    """The API passes the daemon's calls through."""

    def __init__(self, daemon: Daemon) -> None:
        self._daemon = daemon

    async def daemon(self, call: str, *_path: object) -> object:
        return self._daemon.answer(call)

    async def list_fluxnodes(self, _filter: str | None = None) -> object:
        return self._daemon.answer("viewdeterministicfluxnodelist")

    async def get_blockchain_info(self) -> object:
        return self._daemon.answer("getblockchaininfo")

    async def send_raw_transaction(self, hex_string: str) -> str:
        self._daemon.sent.append(hex_string)
        return "sent"


def chains(daemon: Daemon) -> list:
    return [
        RpcChain(cast("FluxRPCClient", Rpc(daemon))),
        ApiChain(cast("FluxAPIClient", Api(daemon))),
    ]


async def test_either_transport_reads_one_state_where_the_calls_are_offered() -> None:
    for chain in chains(Daemon(identity_calls=True, listed=True)):
        state = await chain.node_state(OUTPOINT)
        assert state.identity_known and state.delegates_known
        assert (state.listed, state.address) == (True, "25.209.0.10:16127")
        assert (
            state.identity_key == public("a identity") and state.in_force_since == 431
        )
        assert state.permission_of(public("signer start delegate")) == Permission.START
        assert await chain.height() == 450
        assert not await chain.identity_enforced()


async def test_a_state_is_of_one_block_where_a_block_lands_between_its_calls() -> None:
    """The node's confirm brings its pending pair into force in a block that lands
    after getidentitykey is answered and before getidentitystate is: the key was not
    yet in force for the one and is no longer pending for the other."""
    pending = {"identity_pending_pubkey": IDENTITY["identity_pubkey"]}

    def confirm_lands(daemon: Daemon) -> None:
        daemon.in_force, daemon.keys_state = True, {}

    for transport in (0, 1):
        daemon = Daemon(identity_calls=True, listed=True, keys_state=pending)
        daemon.in_force = False
        daemon.block_at, daemon.lands = "getidentitykey", confirm_lands
        state = await chains(daemon)[transport].node_state(OUTPOINT)
        assert state.identity_key == public("a identity")
        assert state.pending_identity_key is None


async def test_a_chain_that_moves_at_every_read_is_said_to() -> None:
    def again(daemon: Daemon) -> None:
        daemon.lands = again

    for transport in (0, 1):
        daemon = Daemon(identity_calls=True, listed=True)
        daemon.block_at, daemon.lands = "getidentitykey", again
        with pytest.raises(ValidationError, match="a block came"):
            await chains(daemon)[transport].node_state(OUTPOINT)


async def test_a_chain_without_the_calls_says_it_does_not_know() -> None:
    for chain in chains(Daemon(identity_calls=False)):
        state = await chain.node_state(OUTPOINT)
        assert (state.identity_known, state.delegates_known) == (False, False)
        assert state.identity_key is None and state.delegates == []
        assert not await chain.identity_enforced()


async def test_start_over_a_chain_without_the_calls_is_version_6_and_unchecked() -> (
    None
):
    expected = FluxnodeStartTransaction(
        collateral_txhash=OUTPOINT.txid,
        collateral_index=OUTPOINT.n,
        collateral_pubkey=COLLATERAL.pubkey,
        fluxnode_pubkey=public("a node"),
        sig_time=NOW,
    )
    expected.sign(STARTER)
    for transport in (RpcChain, ApiChain):
        daemon = Daemon(identity_calls=False)
        chain = (
            RpcChain(cast("FluxRPCClient", Rpc(daemon)))
            if transport is RpcChain
            else ApiChain(cast("FluxAPIClient", Api(daemon)))
        )
        done = await start(
            chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, send=False, now=NOW
        )
        # nothing says whether the key is a delegate: the chain is left to judge
        assert (done.outcome, done.version) == ("built", 6)
        assert done.transaction == expected.to_hex()


async def test_start_over_either_transport_is_version_7_once_keys_are_set() -> None:
    for chain in chains(Daemon(identity_calls=True)):
        done = await start(
            chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, send=False, now=NOW
        )
        assert (done.outcome, done.version, done.sign_height) == ("built", 7, 450)
        # a key that is no delegate is refused before anything is signed
        done = await start(
            chain, BINDER, OUTPOINT, public("a node"), COLLATERAL, send=False, now=NOW
        )
        assert done.outcome == "refused: the key is no delegate of this outpoint"


async def test_bind_and_view_need_a_chain_that_answers_for_keys() -> None:
    for chain in chains(Daemon(identity_calls=False)):
        with pytest.raises(ValidationError, match="getidentitykey"):
            await bind(chain, BINDER, link("b"), Collateral(pubkey=COLLATERAL.pubkey))
        with pytest.raises(ValidationError, match="listfluxnodedelegates"):
            await view(chain, public("signer bind delegate"), [OUTPOINT])


async def test_a_pending_pair_never_listed_comes_from_getidentitystate() -> None:
    """Bound but not yet started: no list row holds the pending pair,
    getidentitystate does, and the start is version 7."""
    pending = public("a pending identity").hex()
    daemon = Daemon(
        identity_calls=True,
        keys_state={"identity_pending_pubkey": pending, "identity_pending_since": 440},
    )
    chain = RpcChain(cast("FluxRPCClient", Rpc(daemon)))
    state = await chain.node_state(OUTPOINT)
    assert not state.listed
    assert state.pending_identity_key == bytes.fromhex(pending)
    assert state.pending_since == 440
    assert "getidentitystate" in daemon.asked
    assert state.collateral_pubkey is None

    done = await start(
        chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, send=False, now=NOW
    )
    assert done.version == 7


async def test_either_transport_reads_the_collateral_key_from_getidentitystate() -> (
    None
):
    key = COLLATERAL.pubkey
    assert key is not None
    for chain in chains(
        Daemon(identity_calls=True, keys_state={"collateral_pubkey": key.hex()})
    ):
        state = await chain.node_state(OUTPOINT)
        assert state.collateral_pubkey == key
        assert state.collateral_redeem_script is None


async def test_a_multisig_collateral_gives_its_redeem_script() -> None:
    script = bytes.fromhex("5221" + "02" * 33 + "21" + "03" * 33 + "52ae")
    daemon = Daemon(identity_calls=True, keys_state={"redeem_script": script.hex()})
    state = await RpcChain(cast("FluxRPCClient", Rpc(daemon))).node_state(OUTPOINT)
    assert state.collateral_redeem_script == script
    assert state.collateral_pubkey is None
