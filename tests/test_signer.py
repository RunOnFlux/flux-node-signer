"""A delegate's bindings and starts, against a chain that answers from a table."""

import hashlib
from dataclasses import replace

from flux_node_signer.chain import NodeState, node_state
from flux_node_signer.crypto import SECP256K1_ORDER, privkey_to_pubkey, sign_bare
from flux_node_signer.identity import (
    LABEL_PROOF,
    LABEL_VOUCH,
    Basis,
    Delegate,
    KeysV7,
    NodeLink,
    Outpoint,
    Permission,
    StartV7,
    identity_digest,
    key_set_hash,
)
from flux_node_signer.signer import (
    Collateral,
    Standing,
    bind,
    choose_basis,
    delegate_link,
    standing,
    start,
    view,
)
from flux_node_signer.transaction import FluxnodeStartTransaction

NOW = 1795000000
# The chain the table stands for, as its fluxd would give it.
CHAIN = bytes.fromhex(
    "cee0d18d04f3af9e09d942226104b6e0901d8cf1d2695f71b5c28da860879901"
)
HEIGHT = 450


def secret(seed: str) -> bytes:
    number = int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big")
    return (number % (SECP256K1_ORDER - 1) + 1).to_bytes(32, "big")


def public(seed: str) -> bytes:
    return privkey_to_pubkey(secret(seed), compressed=True)


OUTPOINT = Outpoint(hashlib.sha256(b"signer outpoint").hexdigest(), 3)
BINDER = secret("signer bind delegate")
STARTER = secret("signer start delegate")
COLLATERAL = Collateral(pubkey=public("signer collateral"))
MAY_BIND = [Delegate(public("signer bind delegate"), Permission.BIND)]
MAY_START = [Delegate(public("signer start delegate"), Permission.START)]


def link(
    machine: str = "a", vouched_by: str | None = None, outpoint: Outpoint = OUTPOINT
) -> NodeLink:
    """A machine's link: its three keys, its proof, and a vouch by the key named."""
    identity, draw, node = (
        public(f"{machine} {k}") for k in ("identity", "draw", "node")
    )
    key_set = key_set_hash(outpoint, identity, draw, node)
    return NodeLink(
        outpoint,
        identity,
        sign_bare(
            identity_digest(LABEL_PROOF, CHAIN, key_set), secret(f"{machine} identity")
        ),
        draw,
        node,
        sign_bare(identity_digest(LABEL_VOUCH, CHAIN, key_set), secret(vouched_by))
        if vouched_by
        else None,
    )


class TableChain:
    def __init__(self, *states: NodeState, enforced: bool = False) -> None:
        self.states = {s.outpoint: s for s in states}
        self.enforced = enforced
        self.sent: list[bytes] = []
        #: The ids of version 6 transactions, which leave the signature out.
        self.version_6_ids: dict[bytes, str] = {}

    async def identity_enforced(self) -> bool:
        return self.enforced

    async def height(self) -> int:
        return HEIGHT

    async def chain_id(self) -> bytes:
        return CHAIN

    async def node_state(self, outpoint: Outpoint) -> NodeState:
        return self.states.get(outpoint, NodeState(outpoint))

    async def send(self, transaction: bytes) -> str:
        self.sent.append(transaction)
        if transaction in self.version_6_ids:
            return self.version_6_ids[transaction]
        return hashlib.sha256(hashlib.sha256(transaction).digest()).digest()[::-1].hex()


def test_the_basis_is_what_the_chain_shows_for_the_outpoint() -> None:
    unlisted = NodeState(OUTPOINT)
    listed = NodeState(OUTPOINT, listed=True, node_key=public("a node"))
    bound = NodeState(
        OUTPOINT,
        listed=True,
        node_key=public("a node"),
        identity_key=public("a identity"),
    )
    assert choose_basis(link("a"), unlisted, CHAIN) == Basis.NEW
    assert choose_basis(link("a", vouched_by="a node"), unlisted, CHAIN) == Basis.NEW
    # the first binding of a running node: vouched by the node key the list shows
    assert choose_basis(link("a", vouched_by="a node"), listed, CHAIN) == Basis.VOUCHED
    assert choose_basis(link("b", vouched_by="b node"), listed, CHAIN) == Basis.REPLACES
    assert choose_basis(link("a"), listed, CHAIN) == Basis.REPLACES
    # the same machine renewing its keys: vouched by the identity key in force
    assert (
        choose_basis(link("b", vouched_by="a identity"), bound, CHAIN) == Basis.VOUCHED
    )
    # once an identity key is in force the node key vouches for nothing
    assert choose_basis(link("b", vouched_by="a node"), bound, CHAIN) == Basis.REPLACES
    # an outpoint off the list that has had a key is never new again
    lapsed = NodeState(OUTPOINT, identity_key=public("a identity"), in_force_since=420)
    assert choose_basis(link("b"), lapsed, CHAIN) == Basis.REPLACES


async def test_a_bind_delegate_binds_a_new_node_and_starts_nothing() -> None:
    chain = TableChain(NodeState(OUTPOINT, delegates=MAY_BIND))
    done = await bind(chain, BINDER, link("a"), COLLATERAL, now=NOW)
    assert (done.outcome, done.sent, done.basis, done.sign_height) == (
        "sent",
        True,
        "new",
        HEIGHT,
    )
    expected = KeysV7(
        OUTPOINT,
        HEIGHT,
        NOW,
        collateral_pubkey=COLLATERAL.pubkey,
        link=link("a"),
        basis=Basis.NEW,
        by_delegate=True,
    ).sign(BINDER, CHAIN)
    # one transaction, and it is the keys transaction: no start follows it
    assert chain.sent == [expected] and done.transaction == expected.hex()


async def test_a_binding_can_be_built_without_being_sent() -> None:
    chain = TableChain(NodeState(OUTPOINT, delegates=MAY_BIND))
    done = await bind(chain, BINDER, link("a"), COLLATERAL, send=False, now=NOW)
    assert (done.outcome, done.sent) == ("built", False)
    assert chain.sent == [] and done.transaction and done.txid


async def test_nothing_is_signed_for_a_bad_link_or_without_the_bind_permission() -> (
    None
):
    good = link("a")
    forged = replace(good, draw_key=public("b draw"))
    chain = TableChain(NodeState(OUTPOINT, delegates=MAY_BIND))
    done = await bind(chain, BINDER, forged, COLLATERAL, now=NOW)
    assert done.outcome == "refused: the link's proof does not verify on this chain"

    # a key that is no delegate, and one that may only start
    for delegates, key in ((MAY_START, BINDER), (MAY_START, STARTER), ([], BINDER)):
        chain = TableChain(NodeState(OUTPOINT, delegates=delegates))
        done = await bind(chain, key, good, COLLATERAL, now=NOW)
        assert (
            done.outcome == "refused: the key has no bind permission for this outpoint"
        )
        assert chain.sent == [] and done.transaction is None


async def test_keys_the_chain_already_has_are_left_alone() -> None:
    in_force = NodeState(
        OUTPOINT, listed=True, delegates=MAY_BIND, identity_key=public("a identity")
    )
    done = await bind(TableChain(in_force), BINDER, link("a"), COLLATERAL, now=NOW)
    assert done.outcome == "nothing to do: these keys are in force"
    lapsed = replace(in_force, listed=False)
    done = await bind(TableChain(lapsed), BINDER, link("a"), COLLATERAL, now=NOW)
    assert done.outcome == (
        "nothing to do: these keys are in force; start puts the node back in the start"
        " list"
    )
    pending = NodeState(
        OUTPOINT, delegates=MAY_BIND, pending_identity_key=public("a identity")
    )
    done = await bind(TableChain(pending), BINDER, link("a"), COLLATERAL, now=NOW)
    assert done.outcome.startswith("nothing to do: these keys are pending")


async def test_replacing_a_running_machine_is_refused_unless_asked_for() -> None:
    running = NodeState(
        OUTPOINT,
        listed=True,
        address="25.209.0.10:16127",
        node_key=public("a node"),
        delegates=MAY_BIND,
        identity_key=public("a identity"),
    )
    chain = TableChain(running)
    done = await bind(chain, BINDER, link("b"), COLLATERAL, now=NOW)
    assert done.outcome.startswith("refused: this would replace the machine")
    assert "25.209.0.10:16127" in done.outcome and done.basis == "replaces"
    assert chain.sent == []

    done = await bind(chain, BINDER, link("b"), COLLATERAL, allow_replace=True, now=NOW)
    assert (done.outcome, done.basis) == ("sent", "replaces")
    # the same machine's renewed keys need no such word
    renewed = link("b", vouched_by="a identity")
    done = await bind(TableChain(running), BINDER, renewed, COLLATERAL, now=NOW)
    assert (done.outcome, done.basis) == ("sent", "vouched")


async def test_a_multisig_collateral_is_named_by_its_redeem_script() -> None:
    script = bytes.fromhex("5221") + public("one") + bytes.fromhex("21") + public("two")
    collateral = Collateral(redeem_script=script + bytes.fromhex("52ae"))
    chain = TableChain(NodeState(OUTPOINT, delegates=MAY_BIND))
    done = await bind(chain, BINDER, link("a"), collateral, now=NOW)
    expected = KeysV7(
        OUTPOINT,
        HEIGHT,
        NOW,
        redeem_script=collateral.redeem_script,
        link=link("a"),
        basis=Basis.NEW,
        by_delegate=True,
    ).sign(BINDER, CHAIN)
    assert done.outcome == "sent" and chain.sent == [expected]


async def test_the_view_says_where_each_outpoint_stands() -> None:
    other = Outpoint(hashlib.sha256(b"signer other").hexdigest(), 0)
    bound = NodeState(
        OUTPOINT,
        listed=True,
        address="25.209.0.10:16127",
        delegates=MAY_BIND + MAY_START,
        identity_key=public("a identity"),
        in_force_since=431,
    )
    chain = TableChain(bound)
    binder = public("signer bind delegate")
    first, second = await view(chain, binder, [OUTPOINT, other])
    assert (first.standing, first.permission, first.in_force_since) == (
        Standing.BOUND,
        "bind",
        431,
    )
    assert first.identity_fingerprint == link("a").fingerprint()
    assert (second.standing, second.permission, second.listed) == (
        Standing.NOT_NAMED,
        None,
        False,
    )
    (as_starter,) = await view(chain, public("signer start delegate"), [OUTPOINT])
    assert (as_starter.standing, as_starter.permission) == (Standing.BOUND, "start")
    assert standing(NodeState(OUTPOINT, delegates=MAY_BIND), binder) == Standing.UNBOUND
    pending = NodeState(
        OUTPOINT, delegates=MAY_BIND, pending_identity_key=public("b identity")
    )
    assert standing(pending, binder) == Standing.PENDING
    assert first.json()["standing"] == "bound"


def test_the_chains_answers_become_one_state() -> None:
    state = node_state(
        OUTPOINT,
        {
            "ip": "25.209.0.10:16127",
            "pubkey": public("a node").hex(),
            "identity_pending_pubkey": public("b identity").hex(),
            "identity_pending_since": 440,
        },
        {
            "identity_pubkey": public("a identity").hex(),
            "draw_pubkey": public("a draw").hex(),
            "in_force_since": 431,
        },
        {
            "has_delegates": True,
            "delegate_keys": [public("signer bind delegate").hex(), public("s").hex()],
            "permissions": ["bind", "start"],
        },
    )
    assert (
        state.listed
        and state.address == "25.209.0.10:16127"
        and state.in_force_since == 431
    )
    assert (state.identity_key, state.pending_identity_key, state.pending_since) == (
        public("a identity"),
        public("b identity"),
        440,
    )
    assert (
        state.permission_of(public("signer bind delegate")) == Permission.BIND
        and state.permission_of(public("s")) == Permission.START
    )
    empty = node_state(
        OUTPOINT,
        None,
        {"identity_pubkey": "", "draw_pubkey": "", "in_force_since": 0},
        {"has_delegates": False},
    )
    assert empty == NodeState(OUTPOINT)
    # delegates set before permissions existed may start the node and no more
    old = node_state(OUTPOINT, None, {}, {"delegate_keys": [public("s").hex()]})
    assert old.permission_of(public("s")) == Permission.START


def test_the_delegate_link_names_the_owners_outpoints() -> None:
    made = delegate_link(BINDER, [OUTPOINT])
    assert made.proof_verifies() and made.delegate_key == public("signer bind delegate")


def lapsed(delegates: list[Delegate]) -> NodeState:
    """A node off the list whose keys in force are machine a's."""
    bound = link("a")
    return NodeState(
        OUTPOINT,
        delegates=delegates,
        identity_key=bound.identity_key,
        draw_key=bound.draw_key,
        identity_proof=bound.proof,
        in_force_since=431,
    )


async def test_either_delegate_starts_a_node_that_has_left_the_list() -> None:
    for delegates, key in ((MAY_START, STARTER), (MAY_BIND, BINDER)):
        chain = TableChain(lapsed(delegates))
        done = await start(chain, key, OUTPOINT, public("a node"), COLLATERAL, now=NOW)
        assert (done.outcome, done.sent, done.basis) == ("sent", True, None)
        expected = StartV7(
            OUTPOINT,
            public("a node"),
            HEIGHT,
            NOW,
            collateral_pubkey=COLLATERAL.pubkey,
            by_delegate=True,
        ).sign(key, CHAIN)
        assert chain.sent == [expected]
        # it carries nothing of the node's keys
        assert link("a").identity_key not in expected


async def test_a_start_is_refused_for_another_node_key_or_by_no_delegate() -> None:
    chain = TableChain(lapsed(MAY_START))
    done = await start(chain, STARTER, OUTPOINT, public("b node"), COLLATERAL, now=NOW)
    assert (
        done.outcome == "refused: that is not the node key of the node's keys in force"
    )
    done = await start(chain, BINDER, OUTPOINT, public("a node"), COLLATERAL, now=NOW)
    assert done.outcome == "refused: the key is no delegate of this outpoint"
    assert chain.sent == []


async def test_a_listed_node_is_not_started() -> None:
    chain = TableChain(replace(lapsed(MAY_START), listed=True))
    done = await start(chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, now=NOW)
    assert done.outcome == "nothing to do: the node is on the list" and chain.sent == []


async def test_a_node_with_no_keys_is_started_by_version_6_until_enforcement() -> None:
    unbound = NodeState(OUTPOINT, delegates=MAY_START)
    expected = FluxnodeStartTransaction(
        collateral_txhash=OUTPOINT.txid,
        collateral_index=OUTPOINT.n,
        collateral_pubkey=COLLATERAL.pubkey,
        fluxnode_pubkey=public("a node"),
        sig_time=NOW,
    )
    expected.sign(STARTER)
    chain = TableChain(unbound)
    chain.version_6_ids[bytes.fromhex(expected.to_hex())] = expected.get_hash_hex()
    done = await start(chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, now=NOW)
    assert (done.outcome, done.version, done.sign_height) == ("sent", 6, None)
    assert chain.sent == [bytes.fromhex(expected.to_hex())]
    # a version 6 id leaves the signature out
    assert done.txid == expected.get_hash_hex()

    chain = TableChain(unbound, enforced=True)
    done = await start(chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, now=NOW)
    assert done.outcome.startswith("refused: no keys are set for this outpoint")
    assert "bind them first" in done.outcome and chain.sent == []


async def test_a_node_with_keys_is_started_by_version_7_whatever_the_height() -> None:
    for enforced in (False, True):
        chain = TableChain(lapsed(MAY_START), enforced=enforced)
        done = await start(
            chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, now=NOW
        )
        assert (done.outcome, done.version, done.sign_height) == ("sent", 7, HEIGHT)


async def test_a_node_whose_keys_are_pending_can_be_started_for_its_machine() -> None:
    pending = NodeState(
        OUTPOINT, delegates=MAY_START, pending_identity_key=public("a identity")
    )
    chain = TableChain(pending)
    done = await start(chain, STARTER, OUTPOINT, public("a node"), COLLATERAL, now=NOW)
    assert done.outcome == "sent" and len(chain.sent) == 1
    assert done.identity_fingerprint == link("a").fingerprint()
