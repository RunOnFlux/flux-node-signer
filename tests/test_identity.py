"""The version 7 formats against the vectors of the wallet format specification.

Keys are SHA256(seed) mod (n - 1) + 1 for the seeds named; signatures are RFC 6979,
so every byte below is reproduced. The hex is laid out line for line as the
specification prints it.
"""

import hashlib

import pytest

from flux_node_signer.crypto import (
    SECP256K1_ORDER,
    privkey_to_pubkey,
    sign_bare,
    verify_bare,
)
from flux_node_signer.exceptions import ValidationError
from flux_node_signer.identity import (
    LABEL_PROOF,
    LABEL_VOUCH,
    NO_DELEGATES,
    Basis,
    Delegate,
    DelegateLink,
    DelegateTxV7,
    KeysV7,
    NodeLink,
    Outpoint,
    Permission,
    StartV7,
    delegate_link_hash,
    delegates_hash,
    fingerprint,
    identity_digest,
    txid,
)

# Mainnet's chain, as fluxd gives it (`chain_id`).
CHAIN = bytes.fromhex(
    "440490b04957a28debc304562d91075669082a9948ce743b2e6c00a561240500"
)
SIG_TIME = 1795000000
SIGN_HEIGHT = 3200000


def secret(seed: str) -> bytes:
    number = int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big")
    return (number % (SECP256K1_ORDER - 1) + 1).to_bytes(32, "big")


def public(seed: str) -> bytes:
    return privkey_to_pubkey(secret(seed), compressed=True)


COLLATERAL, IDENTITY, DRAW, NODE, BIND_DELEGATE, START_DELEGATE = (
    f"wallet-spec {name}"
    for name in (
        "collateral",
        "identity",
        "draw",
        "node",
        "bind delegate",
        "start delegate",
    )
)
OUTPOINT = Outpoint(hashlib.sha256(b"wallet-spec outpoint").hexdigest(), 0)
MULTISIG_OUTPOINT = Outpoint(
    hashlib.sha256(b"wallet-spec multisig outpoint").hexdigest(), 1
)
REDEEM_SCRIPT = bytes.fromhex(
    "52210360d25ed92df69fa4813e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b1fb8"
    "19ab3e4ed48c329694cdcca3f98e7719931d4b113452ae"
)

PROOF = (
    "783cd8766cffabdd38eb41e224ab6fe1242d8bbb1ef4a0dc19b9172200c8d6277511ce0aa4c318fda42ce77ac6f11dee"
    "6dd2996380c79740371a7b60246958ff"
)
VOUCH = (
    "77779a5399c5c92b208fb34f77e180b02a9d900d0764704d035e96c456edc78e2b8fabb6184104f1238dc92c060ed505"
    "cf91f562f5c0552c7e1f5a8ad0266331"
)
LINK = (
    "FLUXID1 3a27e50730bbcd1b69caa14a80e829be896aa981d35ca625266a59012dbc2d05:0 "
    "0279b6864bc95a88eb3f91611d5ec1a31397ace59801c003e9ade49d5830f50e66 "
    f"{PROOF} "
    "033bfb696841cdadf4a68a6f03fb96c1c826be077b2c04fe7d3f426948cf6f6b24 "
    "02929ca91adbb36086a573b026a2682ba7adaf45fb2506240cbbab1e5107338cff "
    f"{VOUCH}"
)
MULTISIG_PROOF = (
    "d0ff8ac5d299c1ea98072958a075019264f59849561a2d4f03351e2d5375c2863dbc78f863fb174412a249819d83fa80"
    "e525638fa6154ecd84d51b9b39962ab4"
)
DELEGATE_LINK = (
    "FLUXBND1 02ff0861fdbe700295c487fdc2ccc4b54085ef363eb59bbc9432be0a2055806142 "
    "0ce009641ca80f220d99b9e0f56e0852bc24ef2d9e8be1d373c502f5193f17d8014174ac639ebcfce65de600adce80f4"
    "90e511727945e027b6d304a4d454967f "
    "3a27e50730bbcd1b69caa14a80e829be896aa981d35ca625266a59012dbc2d05:0"
)

KEYS_NEW = (
    "07000000130102000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e66783cd8766cffabdd38eb41e224ab6fe1242d8bbb1ef4a0dc19b9172200c8d6277511ce0aa4c3"
    "18fda42ce77ac6f11dee6dd2996380c79740371a7b60246958ff033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b2401411f8772d3b94c5d0dc43080f8575f7747ec25ce9168db79678dc0e79aeccc83c3d93a3d"
    "858a912f18389c241ed22d2c022453807130ba4a778be7db460e677d17f3"
)
KEYS_VOUCHED = (
    "07000000130102000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e66783cd8766cffabdd38eb41e224ab6fe1242d8bbb1ef4a0dc19b9172200c8d6277511ce0aa4c3"
    "18fda42ce77ac6f11dee6dd2996380c79740371a7b60246958ff033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b240277779a5399c5c92b208fb34f77e180b02a9d900d0764704d035e96c456edc78e2b8fabb6"
    "184104f1238dc92c060ed505cf91f562f5c0552c7e1f5a8ad0266331411fe1f4684aaa83ab0cbd5faebabe338383b307"
    "3ac87264dd46f264e2c38397284825c611990e3c55e74f2895b79ec8b1e7357823174ed07cd927c7e95ab1a148ad"
)
KEYS_REPLACES = (
    "07000000130102000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e66783cd8766cffabdd38eb41e224ab6fe1242d8bbb1ef4a0dc19b9172200c8d6277511ce0aa4c3"
    "18fda42ce77ac6f11dee6dd2996380c79740371a7b60246958ff033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b24034120e2f78a1350c92d1cc5eb01718664b784fb0d18af4d8f71c36a44593720bb607979ca"
    "426ce6a6c2358a85903754feb01fc3b4a868f2d106bb02420c9e954c2f23"
)
KEYS_BY_DELEGATE = (
    "07000000130103000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e66783cd8766cffabdd38eb41e224ab6fe1242d8bbb1ef4a0dc19b9172200c8d6277511ce0aa4c3"
    "18fda42ce77ac6f11dee6dd2996380c79740371a7b60246958ff033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b240141205c430bbea9b7e3abe2c857dd2e1c8fd44fe7ca10e9c9881184b9af31b15599aa1632"
    "c518fb60581a6bcf22b2db0ce382e58fb6f2134b2030c55bede44cf9558e"
)
KEYS_CANCEL = (
    "07000000130100000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d10c086fd6a4120ac750c37592786"
    "445dbe0c7a9555aeaf9aab0967d2083c7937f2a733951e92b80a5b34d9313f398c8e5de282afb81c542ff3379c69d5e3"
    "b7fb69c5ca9afa7ea4"
)
START_BY_OWNER = (
    "07000000020100000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a411f1b8d6e5da7ea317b114d82afbaeb529b5c522e1b5b"
    "db25d9c2c35c93c056ea7c649e3f582a46f082623e84f6af54bdeb32b89077471d29d4d38427c23b6a31b9"
)
START_BY_DELEGATE = (
    "07000000020101000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a4120f3193571b88fccfcb7887ca1f6779a370f467a126e"
    "ec07780d7c97036c6dc52a2195e608d3a91490d517a5463665b109e3ba79be251fa7c53cb1a852eedca5aa"
)
DELEGATE_TX = (
    "07000000120100000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d10c086fd6a0201022102ff0861fd"
    "be700295c487fdc2ccc4b54085ef363eb59bbc9432be0a205580614221032fd4ae79f7a38ba3808697cc746afdbc3f69"
    "4a43233ee438c1d47e7a3e34e46502010000000000000000000000000000000000000000000000000000000000000000"
    "0041203b1663390f3fa34889e96a45ea15702b21710eb00ddd5f6d3e3ecca050080a55204e6d6be5430ca0e32410275e"
    "11ac190c2b4538f6df0d80a22ea13378ab59a5"
)
MULTISIG_KEYS_NEW = (
    "07000000130202000000d4300005856b62f55874e3c4512f8e843f2df017c0bbb8326ad9c34be9195c62942c6f010000"
    "002102929ca91adbb36086a573b026a2682ba7adaf45fb2506240cbbab1e5107338cff4752210360d25ed92df69fa481"
    "3e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b1fb819ab3e4ed48c329694cdcca3"
    "f98e7719931d4b113452aec086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c003e9ade49d5830f50e66"
    "d0ff8ac5d299c1ea98072958a075019264f59849561a2d4f03351e2d5375c2863dbc78f863fb174412a249819d83fa80"
    "e525638fa6154ecd84d51b9b39962ab4033bfb696841cdadf4a68a6f03fb96c1c826be077b2c04fe7d3f426948cf6f6b"
    "2401411f2d9e8d16b83b892cda882c7cd9c19c3731008fe4413280874d4a1485fcc48611367a37dd065d99d9a8a3f7b5"
    "e7353d2c60e56d713b0e20d1af0e33b8c055eecf"
)
MULTISIG_START = (
    "07000000020200000000d4300005856b62f55874e3c4512f8e843f2df017c0bbb8326ad9c34be9195c62942c6f010000"
    "002102929ca91adbb36086a573b026a2682ba7adaf45fb2506240cbbab1e5107338cff4752210360d25ed92df69fa481"
    "3e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b1fb819ab3e4ed48c329694cdcca3"
    "f98e7719931d4b113452aec086fd6a411f7179710786af40de0ae52631bcd899936edaddaa9c6ba728efed2103906c2c"
    "a41f273bcc7206552379f43dd357089c76becde7818a04c5806d018ca17c57a2fe"
)
MULTISIG_DELEGATE_TX = (
    "07000000120200000000d4300005856b62f55874e3c4512f8e843f2df017c0bbb8326ad9c34be9195c62942c6f010000"
    "004752210360d25ed92df69fa4813e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b"
    "1fb819ab3e4ed48c329694cdcca3f98e7719931d4b113452aec086fd6a0201022102ff0861fdbe700295c487fdc2ccc4"
    "b54085ef363eb59bbc9432be0a205580614221032fd4ae79f7a38ba3808697cc746afdbc3f694a43233ee438c1d47e7a"
    "3e34e46502010000000000000000000000000000000000000000000000000000000000000000004120dda8f83aab025b"
    "b29b055f97039d8ddecf724cfc2e79b7e6bbfde9daea56424a1456bbe5732d921954f2b22ae4992be516932264e9535f"
    "b17e64ca8067e8ee50"
)


@pytest.fixture
def link() -> NodeLink:
    return NodeLink.parse(LINK)


def test_the_seeds_give_the_specifications_keys() -> None:
    assert (
        public(COLLATERAL).hex()
        == "03a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d10"
    )
    assert (
        public(BIND_DELEGATE).hex()
        == "02ff0861fdbe700295c487fdc2ccc4b54085ef363eb59bbc9432be0a2055806142"
    )
    assert OUTPOINT.serialize().hex() == (
        "052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a00000000"
    )


def test_a_link_is_read_and_written_as_one_line_and_by_field(link: NodeLink) -> None:
    assert link.outpoint == OUTPOINT
    assert (link.identity_key, link.draw_key, link.node_key) == (
        public(IDENTITY),
        public(DRAW),
        public(NODE),
    )
    assert link.line() == LINK
    fields = {
        "outpoint": str(OUTPOINT),
        "identitykey": public(IDENTITY).hex(),
        "proof": PROOF,
        "drawkey": public(DRAW).hex(),
        "nodekey": public(NODE).hex(),
        "vouch": VOUCH,
    }
    assert NodeLink.from_fields(fields) == link
    del fields["vouch"]
    assert NodeLink.from_fields(fields).vouch is None
    assert NodeLink.from_fields(fields).line() == LINK.rsplit(" ", 1)[0]


def test_the_key_set_hash_the_digests_and_the_fingerprints(link: NodeLink) -> None:
    key_set = link.key_set_hash()
    assert (
        key_set.hex()
        == "9d1cfba213a3d136315203223d3e0052606f3639920e77439b2217dbddc49fce"
    )
    assert identity_digest(LABEL_PROOF, CHAIN, key_set).hex() == (
        "f38d72944ed31d36975dfc38f6bf6a3664b8f9b824bd192eaef97b86730f880c"
    )
    assert identity_digest(LABEL_VOUCH, CHAIN, key_set).hex() == (
        "d5ed163326bf782df703f6f8997e39eaf6ccb99f8ac3bc4f84b02121681e35f0"
    )
    assert link.fingerprint() == "cbba c6ec b3b6 1c06 f87f fadf fcbf 9f17"
    assert (
        fingerprint(public(BIND_DELEGATE)) == "9c34 af45 edef 87cd e432 209c 54cd 5d05"
    )


def test_the_proof_and_the_vouch_are_the_identity_keys_and_the_node_keys(
    link: NodeLink,
) -> None:
    key_set = link.key_set_hash()
    assert (
        sign_bare(identity_digest(LABEL_PROOF, CHAIN, key_set), secret(IDENTITY)).hex()
        == PROOF
    )
    assert (
        sign_bare(identity_digest(LABEL_VOUCH, CHAIN, key_set), secret(NODE)).hex()
        == VOUCH
    )
    assert link.proof_verifies(CHAIN)
    assert link.vouched_by(public(NODE), CHAIN)
    assert not link.vouched_by(public(IDENTITY), CHAIN)
    assert not NodeLink.parse(LINK.rsplit(" ", 1)[0]).vouched_by(public(NODE), CHAIN)


def test_a_link_with_a_key_swapped_fails_its_proof(link: NodeLink) -> None:
    swapped = NodeLink(
        link.outpoint,
        link.identity_key,
        link.proof,
        public(BIND_DELEGATE),
        link.node_key,
    )
    assert not swapped.proof_verifies(CHAIN)
    moved = NodeLink(
        MULTISIG_OUTPOINT, link.identity_key, link.proof, link.draw_key, link.node_key
    )
    assert not moved.proof_verifies(CHAIN)


def test_a_signature_with_s_in_the_upper_half_is_refused(link: NodeLink) -> None:
    digest = identity_digest(LABEL_PROOF, CHAIN, link.key_set_hash())
    r, s = link.proof[:32], int.from_bytes(link.proof[32:], "big")
    high = r + (SECP256K1_ORDER - s).to_bytes(32, "big")
    assert verify_bare(digest, link.proof, link.identity_key)
    assert not verify_bare(digest, high, link.identity_key)


def test_a_link_and_a_transaction_of_one_chain_are_not_of_another(
    link: NodeLink,
) -> None:
    other = bytes.fromhex(
        "cee0d18d04f3af9e09d942226104b6e0901d8cf1d2695f71b5c28da860879901"
    )
    assert link.proof_verifies(CHAIN) and not link.proof_verifies(other)
    assert link.vouched_by(public(NODE), CHAIN)
    assert not link.vouched_by(public(NODE), other)
    here = keys(link).sign(secret(COLLATERAL), CHAIN)
    there = keys(link).sign(secret(COLLATERAL), other)
    assert here[:-65] == there[:-65] and here[-65:] != there[-65:]
    with pytest.raises(ValueError):
        identity_digest(LABEL_PROOF, CHAIN[:31], link.key_set_hash())


@pytest.mark.parametrize(
    "line",
    [
        LINK + " ",
        LINK.replace("FLUXID1", "FLUXID2"),
        LINK.upper().replace("FLUXID1", "FLUXID1"),
        LINK.replace(":0 ", ":00 "),
        LINK.replace(":0 ", ":4294967296 "),
        LINK.replace("  ", " ").replace(" 0279", "  0279"),
        LINK[:-2],
        LINK + " 00",
        " ".join(LINK.split(" ")[:5]),
        # an x coordinate that is on no point of the curve
        LINK.replace(public(DRAW).hex(), "02" + "00" * 31 + "05"),
    ],
)
def test_anything_but_an_exact_link_is_refused(line: str) -> None:
    with pytest.raises(ValidationError):
        NodeLink.parse(line)


def keys(link: NodeLink | None, basis: Basis = Basis.NEW, **how) -> KeysV7:
    return KeysV7(
        OUTPOINT,
        SIGN_HEIGHT,
        SIG_TIME,
        collateral_pubkey=public(COLLATERAL),
        link=link,
        basis=basis,
        **how,
    )


def test_a_keys_transaction_on_each_basis(link: NodeLink) -> None:
    for basis, expected, expected_txid in (
        (
            Basis.NEW,
            KEYS_NEW,
            "9f3f538babd989acc8aae4799550e3deb79eef93f3b06d446f885e50b63fbbb0",
        ),
        (
            Basis.VOUCHED,
            KEYS_VOUCHED,
            "96d18a0d44fd371094c74155492f807e0e09045bbc5e779e0aea486239e163e9",
        ),
        (
            Basis.REPLACES,
            KEYS_REPLACES,
            "23e4b97886229356560a01009ca13cf86be0dd6e01de6808181b16784e004a08",
        ),
    ):
        signed = keys(link, basis).sign(secret(COLLATERAL), CHAIN)
        assert signed.hex() == expected
        assert txid(signed) == expected_txid


def test_a_keys_transaction_is_refused_before_it_is_built_when_it_contradicts_itself(
    link: NodeLink,
) -> None:
    elsewhere = NodeLink(
        MULTISIG_OUTPOINT,
        link.identity_key,
        bytes.fromhex(MULTISIG_PROOF),
        link.draw_key,
        link.node_key,
    )
    unvouched = NodeLink(
        link.outpoint, link.identity_key, link.proof, link.draw_key, link.node_key
    )
    with pytest.raises(ValidationError):
        keys(elsewhere)
    with pytest.raises(ValidationError):
        keys(unvouched, Basis.VOUCHED)
    with pytest.raises(ValidationError):
        KeysV7(OUTPOINT, SIGN_HEIGHT, SIG_TIME, link=link)
    with pytest.raises(ValidationError):
        KeysV7(
            OUTPOINT,
            SIGN_HEIGHT,
            SIG_TIME,
            collateral_pubkey=public(COLLATERAL),
            redeem_script=REDEEM_SCRIPT,
            link=link,
        )
    # only the owner cancels
    with pytest.raises(ValidationError):
        keys(None, by_delegate=True)


def test_a_delegates_signature_is_marked_by_one_bit_and_adds_no_field(
    link: NodeLink,
) -> None:
    by_delegate = keys(link, by_delegate=True)
    signed = by_delegate.sign(secret(BIND_DELEGATE), CHAIN)
    assert signed.hex() == KEYS_BY_DELEGATE
    assert (
        txid(signed)
        == "5875934a8eb26040b3ddcefda5c9641a9ae5a5221e0a731ae4d3e7fcb8d78494"
    )
    owner, delegate = keys(link).unsigned(), by_delegate.unsigned()
    assert owner[5:9] == (0x0201).to_bytes(4, "little")
    assert delegate[5:9] == (0x0301).to_bytes(4, "little")
    assert delegate[:5] + delegate[9:] == owner[:5] + owner[9:]


def test_a_keys_transaction_with_no_link_cancels_and_names_no_node_key(
    link: NodeLink,
) -> None:
    cancel = keys(None)
    signed = cancel.sign(secret(COLLATERAL), CHAIN)
    assert signed.hex() == KEYS_CANCEL
    assert (
        txid(signed)
        == "fceea15a2c50e61773129374ffadafe0489e23edc5b40b147c9bbb57548df8b4"
    )
    assert cancel.unsigned()[5:9] == (0x0001).to_bytes(4, "little")
    assert link.node_key not in cancel.unsigned()


def start(**how) -> StartV7:
    return StartV7(
        OUTPOINT,
        public(NODE),
        SIGN_HEIGHT,
        SIG_TIME,
        collateral_pubkey=public(COLLATERAL),
        **how,
    )


def test_a_start_carries_no_keys_whoever_signs_it(link: NodeLink) -> None:
    by_owner = start().sign(secret(COLLATERAL), CHAIN)
    assert by_owner.hex() == START_BY_OWNER
    assert (
        txid(by_owner)
        == "0581537b3caab1d48c288eaf2ab5edb7a4e4c1a721126799d7e20223377e1525"
    )
    by_delegate = start(by_delegate=True).sign(secret(START_DELEGATE), CHAIN)
    assert by_delegate.hex() == START_BY_DELEGATE
    assert (
        txid(by_delegate)
        == "e227d11527fdd82fcc68ce721e8b2610aff582074934f549460bcd6bd38c9b5e"
    )
    owner, delegate = start().unsigned(), start(by_delegate=True).unsigned()
    assert owner[5:9] == (0x0001).to_bytes(4, "little")
    assert delegate[5:9] == (0x0101).to_bytes(4, "little")
    assert delegate[:5] + delegate[9:] == owner[:5] + owner[9:]
    assert link.identity_key not in owner and link.draw_key not in owner
    with pytest.raises(ValidationError):
        StartV7(OUTPOINT, public(NODE), SIGN_HEIGHT, SIG_TIME)


def chosen() -> list[Delegate]:
    return [
        Delegate(public(BIND_DELEGATE), Permission.BIND),
        Delegate(public(START_DELEGATE), Permission.START),
    ]


def test_the_delegates_hash_and_the_delegate_transaction() -> None:
    assert (
        delegates_hash(chosen()).hex()
        == "61169c836460268f2836961854c814b2eb8d70ea8adef3687285bd2c01a76bcc"
    )
    tx = DelegateTxV7(
        OUTPOINT,
        SIGN_HEIGHT,
        SIG_TIME,
        chosen(),
        NO_DELEGATES,
        collateral_pubkey=public(COLLATERAL),
    ).sign(secret(COLLATERAL), CHAIN)
    assert tx.hex() == DELEGATE_TX
    assert (
        txid(tx) == "3f98ba62bd276a333aaab8bc7653d2929c8c80659c44feebf68432aee0b33e29"
    )
    with pytest.raises(ValidationError):
        DelegateTxV7(
            OUTPOINT,
            SIGN_HEIGHT,
            SIG_TIME,
            chosen() * 3,
            collateral_pubkey=public(COLLATERAL),
        ).sign(secret(COLLATERAL), CHAIN)


def test_a_multisig_collateral() -> None:
    link = NodeLink(
        MULTISIG_OUTPOINT,
        public(IDENTITY),
        bytes.fromhex(MULTISIG_PROOF),
        public(DRAW),
        public(NODE),
    )
    assert link.proof_verifies(CHAIN)
    bound = KeysV7(
        MULTISIG_OUTPOINT,
        SIGN_HEIGHT,
        SIG_TIME,
        redeem_script=REDEEM_SCRIPT,
        link=link,
        basis=Basis.NEW,
    ).sign(secret("wallet-spec cosigner one"), CHAIN)
    assert bound.hex() == MULTISIG_KEYS_NEW
    assert (
        txid(bound)
        == "690b4277114e4670e37d1b25bd6a5ca15f35b1b0e34ed6cbb7c0cbd14691991e"
    )
    started = StartV7(
        MULTISIG_OUTPOINT,
        public(NODE),
        SIGN_HEIGHT,
        SIG_TIME,
        redeem_script=REDEEM_SCRIPT,
    ).sign(secret("wallet-spec cosigner one"), CHAIN)
    assert started.hex() == MULTISIG_START
    assert (
        txid(started)
        == "820047f2fc823ada9a78c8308d3925c2691e2ad2d28a6b447766923d61e9c122"
    )
    delegate = DelegateTxV7(
        MULTISIG_OUTPOINT,
        SIGN_HEIGHT,
        SIG_TIME,
        chosen(),
        redeem_script=REDEEM_SCRIPT,
    ).sign(secret("wallet-spec cosigner two"), CHAIN)
    assert delegate.hex() == MULTISIG_DELEGATE_TX
    assert (
        txid(delegate)
        == "673c203342df63e3a9c36f9d7e8a7ae7ff887fa09b1ca08a63be7de2a7b6eec9"
    )


def test_a_delegate_link() -> None:
    link = DelegateLink.make(secret(BIND_DELEGATE), [OUTPOINT])
    assert delegate_link_hash(public(BIND_DELEGATE), [OUTPOINT]).hex() == (
        "9792cef37c30cdb1b4fef5f047a73f4084e82b007e2860ca9b78d82c942240fe"
    )
    assert link.line() == DELEGATE_LINK
    assert DelegateLink.parse(DELEGATE_LINK) == link and link.proof_verifies()
    assert DelegateLink.from_fields(link.fields()) == link
    assert link.fields()["fingerprint"] == "9c34 af45 edef 87cd e432 209c 54cd 5d05"
    # an outpoint added or changed fails the proof
    widened = DelegateLink(link.delegate_key, link.proof, (OUTPOINT, MULTISIG_OUTPOINT))
    assert not widened.proof_verifies()
    with pytest.raises(ValidationError):
        DelegateLink.parse(DELEGATE_LINK + " " + str(OUTPOINT))
    with pytest.raises(ValidationError):
        DelegateLink.parse(" ".join(DELEGATE_LINK.split(" ")[:3]))
    # the prefix is the link's own: a delegate transaction's signature label is another
    with pytest.raises(ValidationError):
        DelegateLink.parse(DELEGATE_LINK.replace("FLUXBND1", "FLUXDLG1"))
