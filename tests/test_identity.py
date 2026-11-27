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
    "6a80700fadcf25d4f7a4afef5f4407b500c7ca3e41a3014f856b9a7ce6ce6ead35383892bb4250083eaabea385fc82bf"
    "413b481b77d9a0313595db03553f3dfb"
)
VOUCH = (
    "6e273f3f93468828912717f1f3803b2cf1c2e2ed02c58182bc15f119a162f3a44bfc2837aff39f03dcb539c379384f4a"
    "8a1e723b851a8310fcc6eabe54e62e06"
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
    "b35e1c1560d58d31ad954ce3069e4adc30f4a151d9f2ffe09e475bee4dc13520382527dbb08a721cec655a4dff98d8ea"
    "7975af9109508a36300147775b912691"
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
    "03e9ade49d5830f50e666a80700fadcf25d4f7a4afef5f4407b500c7ca3e41a3014f856b9a7ce6ce6ead35383892bb42"
    "50083eaabea385fc82bf413b481b77d9a0313595db03553f3dfb033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b2401412016f4203b6f4a5ac2241d21cfdb36b7478b46809f281e39b888bee5c3c8e7783e210e"
    "bac7c17bbd856894936217fc61a630ffacb1b47e02716b31001508106df8"
)
KEYS_VOUCHED = (
    "07000000130102000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e666a80700fadcf25d4f7a4afef5f4407b500c7ca3e41a3014f856b9a7ce6ce6ead35383892bb42"
    "50083eaabea385fc82bf413b481b77d9a0313595db03553f3dfb033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b24026e273f3f93468828912717f1f3803b2cf1c2e2ed02c58182bc15f119a162f3a44bfc2837"
    "aff39f03dcb539c379384f4a8a1e723b851a8310fcc6eabe54e62e06411f4b732e5972c35bbb6dc43b3ef33c8ad42a87"
    "22496593cfb73e9a6267e47e32c11caa46fb6ce76503bf2066df3b34fe190131cfdb39526e89f1a579de584f2e63"
)
KEYS_REPLACES = (
    "07000000130102000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e666a80700fadcf25d4f7a4afef5f4407b500c7ca3e41a3014f856b9a7ce6ce6ead35383892bb42"
    "50083eaabea385fc82bf413b481b77d9a0313595db03553f3dfb033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b24034120e039b0b860200b60ab0e4d6920727cbad85f64dbc1158b711110ac68556411cd5eec"
    "712363133167b2e72cbd8977699d5f3766c3ba43afefab5450dd254a4aa1"
)
KEYS_BY_DELEGATE = (
    "07000000130103000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c0"
    "03e9ade49d5830f50e666a80700fadcf25d4f7a4afef5f4407b500c7ca3e41a3014f856b9a7ce6ce6ead35383892bb42"
    "50083eaabea385fc82bf413b481b77d9a0313595db03553f3dfb033bfb696841cdadf4a68a6f03fb96c1c826be077b2c"
    "04fe7d3f426948cf6f6b2401411fb9cfc7cdfcae710664a88c121b34e5d7817a7ae3f0036147a2d88e77cbe7c38247a7"
    "90b1ef727bde5c8c5606eee499a5f0cdf2db2534056ac6b0096eec8c7bc5"
)
KEYS_CANCEL = (
    "07000000130100000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d10c086fd6a411fa444a6855a8f67"
    "ccfe8c0f26a892ad29710bd35075861274ded7b11ea36798922cdc40f396118a06f16a1872b708dea6f21981acb98dd4"
    "5b91a8cfb1107665c9"
)
START_BY_OWNER = (
    "07000000020100000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a411fcdec7cb32f368eaf1a03cd4c2dd4cdc5cf10a949e1"
    "8868d42f66b5c70de8bcd46b1592cde75d2fa0c882bebdf626a092271f08ec4201063ac8f3d53507c7e6f6"
)
START_BY_DELEGATE = (
    "07000000020101000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d102102929ca91adbb36086a573b0"
    "26a2682ba7adaf45fb2506240cbbab1e5107338cffc086fd6a411fa45ffb847234ae2af7941d7e5ca9868e5fd02e7200"
    "93a2262a5091063c2764f95c410910e575ffc5bb438f57d685f60c20c0e8863532785f3b2f8c0381020034"
)
DELEGATE_TX = (
    "07000000120100000000d43000052dbc2d01596a2625a65cd381a96a89be29e8804aa1ca691bcdbb3007e5273a000000"
    "002103a0af5d06f4a1be944b203994f7ba86a87834555ec1e02a854a7f10d57e068d10c086fd6a0201022102ff0861fd"
    "be700295c487fdc2ccc4b54085ef363eb59bbc9432be0a205580614221032fd4ae79f7a38ba3808697cc746afdbc3f69"
    "4a43233ee438c1d47e7a3e34e46502010000000000000000000000000000000000000000000000000000000000000000"
    "0041206b75f521af3212bc0649d53df8364ffe5735431ca31b84abd99fcef292578e9f4d10d3255113593a8709dd12c9"
    "0359c5e494c8e8377fc3c418216a288f78a654"
)
MULTISIG_KEYS_NEW = (
    "07000000130202000000d4300005856b62f55874e3c4512f8e843f2df017c0bbb8326ad9c34be9195c62942c6f010000"
    "002102929ca91adbb36086a573b026a2682ba7adaf45fb2506240cbbab1e5107338cff4752210360d25ed92df69fa481"
    "3e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b1fb819ab3e4ed48c329694cdcca3"
    "f98e7719931d4b113452aec086fd6a0279b6864bc95a88eb3f91611d5ec1a31397ace59801c003e9ade49d5830f50e66"
    "b35e1c1560d58d31ad954ce3069e4adc30f4a151d9f2ffe09e475bee4dc13520382527dbb08a721cec655a4dff98d8ea"
    "7975af9109508a36300147775b912691033bfb696841cdadf4a68a6f03fb96c1c826be077b2c04fe7d3f426948cf6f6b"
    "2401411f606c81145e5afc24f8ef47977a1e9517599092b9bb8619352d3c1d0c6cbbf4060ebc104405112b96c6152b09"
    "db17b3bd7d067ba4eee1143ba5cb7e28c8f2e631"
)
MULTISIG_START = (
    "07000000020200000000d4300005856b62f55874e3c4512f8e843f2df017c0bbb8326ad9c34be9195c62942c6f010000"
    "002102929ca91adbb36086a573b026a2682ba7adaf45fb2506240cbbab1e5107338cff4752210360d25ed92df69fa481"
    "3e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b1fb819ab3e4ed48c329694cdcca3"
    "f98e7719931d4b113452aec086fd6a411fcfb8f3a7ca47f44db162da8a7f4c3dca0431f1dfdd0012ff62cdcea21a8eab"
    "831a2f9ec87407218f0676069178cb049b960a886b092cd47fee82dd06e1bba07d"
)
MULTISIG_DELEGATE_TX = (
    "07000000120200000000d4300005856b62f55874e3c4512f8e843f2df017c0bbb8326ad9c34be9195c62942c6f010000"
    "004752210360d25ed92df69fa4813e272dfd906484cc1e69f1de566dc4f2e66fe307178a492103f306d07414fe27879b"
    "1fb819ab3e4ed48c329694cdcca3f98e7719931d4b113452aec086fd6a0201022102ff0861fdbe700295c487fdc2ccc4"
    "b54085ef363eb59bbc9432be0a205580614221032fd4ae79f7a38ba3808697cc746afdbc3f694a43233ee438c1d47e7a"
    "3e34e465020100000000000000000000000000000000000000000000000000000000000000000041201771c85e28ef81"
    "f5cd2ad551e8c813e613c6cd374b228e1c233cac2c8d813cae7f0b75b170b575cb858d7921a3b99274f961617789dfef"
    "cd2c84a7efffa0ca2e"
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
    assert identity_digest(LABEL_PROOF, key_set).hex() == (
        "3890d89e6c6aac3ad587bd19defaff76cf09d3ae0ce479a4d9ee003b5293d285"
    )
    assert identity_digest(LABEL_VOUCH, key_set).hex() == (
        "67c46c2645ae05e0074320844b40fe54aacd08fb991de4bebade8dce9e17edfb"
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
        sign_bare(identity_digest(LABEL_PROOF, key_set), secret(IDENTITY)).hex()
        == PROOF
    )
    assert sign_bare(identity_digest(LABEL_VOUCH, key_set), secret(NODE)).hex() == VOUCH
    assert link.proof_verifies()
    assert link.vouched_by(public(NODE))
    assert not link.vouched_by(public(IDENTITY))
    assert not NodeLink.parse(LINK.rsplit(" ", 1)[0]).vouched_by(public(NODE))


def test_a_link_with_a_key_swapped_fails_its_proof(link: NodeLink) -> None:
    swapped = NodeLink(
        link.outpoint,
        link.identity_key,
        link.proof,
        public(BIND_DELEGATE),
        link.node_key,
    )
    assert not swapped.proof_verifies()
    moved = NodeLink(
        MULTISIG_OUTPOINT, link.identity_key, link.proof, link.draw_key, link.node_key
    )
    assert not moved.proof_verifies()


def test_a_signature_with_s_in_the_upper_half_is_refused(link: NodeLink) -> None:
    digest = identity_digest(LABEL_PROOF, link.key_set_hash())
    r, s = link.proof[:32], int.from_bytes(link.proof[32:], "big")
    high = r + (SECP256K1_ORDER - s).to_bytes(32, "big")
    assert verify_bare(digest, link.proof, link.identity_key)
    assert not verify_bare(digest, high, link.identity_key)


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
            "f1708d521a4a44adbb3a7a6d58855eec16efb4faaf5a322379e1d52d5100f375",
        ),
        (
            Basis.VOUCHED,
            KEYS_VOUCHED,
            "88fd29bbcfcd689f910b6e8c003078a7db9ba938ca2d64aaa6b95b10d7d14dd3",
        ),
        (
            Basis.REPLACES,
            KEYS_REPLACES,
            "c420aafdea9b34283c9f9169f95f2084bd4852b0d23b6f560a6cc8753875584e",
        ),
    ):
        signed = keys(link, basis).sign(secret(COLLATERAL))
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
    signed = by_delegate.sign(secret(BIND_DELEGATE))
    assert signed.hex() == KEYS_BY_DELEGATE
    assert (
        txid(signed)
        == "b53343663d27ea823acdb38d7bf2160baf63fac7541c34a0dccae1ee1b060479"
    )
    owner, delegate = keys(link).unsigned(), by_delegate.unsigned()
    assert owner[5:9] == (0x0201).to_bytes(4, "little")
    assert delegate[5:9] == (0x0301).to_bytes(4, "little")
    assert delegate[:5] + delegate[9:] == owner[:5] + owner[9:]


def test_a_keys_transaction_with_no_link_cancels_and_names_no_node_key(
    link: NodeLink,
) -> None:
    cancel = keys(None)
    signed = cancel.sign(secret(COLLATERAL))
    assert signed.hex() == KEYS_CANCEL
    assert (
        txid(signed)
        == "d2382ea8819540a226ce5a20a05930563ea9e6d3d0068d45b54ae6a1090e711d"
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
    by_owner = start().sign(secret(COLLATERAL))
    assert by_owner.hex() == START_BY_OWNER
    assert (
        txid(by_owner)
        == "1d02c809fe45372066d4396befd4a597983eb996cac6cb0b65ff606904842b51"
    )
    by_delegate = start(by_delegate=True).sign(secret(START_DELEGATE))
    assert by_delegate.hex() == START_BY_DELEGATE
    assert (
        txid(by_delegate)
        == "486e584b4a8e02e356dbb2b8f460f8ee7508c5db2b7766313aa6841413fbb5d7"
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
    ).sign(secret(COLLATERAL))
    assert tx.hex() == DELEGATE_TX
    assert (
        txid(tx) == "ad1fd737825809140656685090856a1fed25290d91ff03b2396e5bd7f43d6845"
    )
    with pytest.raises(ValidationError):
        DelegateTxV7(
            OUTPOINT,
            SIGN_HEIGHT,
            SIG_TIME,
            chosen() * 3,
            collateral_pubkey=public(COLLATERAL),
        ).sign(secret(COLLATERAL))


def test_a_multisig_collateral() -> None:
    link = NodeLink(
        MULTISIG_OUTPOINT,
        public(IDENTITY),
        bytes.fromhex(MULTISIG_PROOF),
        public(DRAW),
        public(NODE),
    )
    assert link.proof_verifies()
    bound = KeysV7(
        MULTISIG_OUTPOINT,
        SIGN_HEIGHT,
        SIG_TIME,
        redeem_script=REDEEM_SCRIPT,
        link=link,
        basis=Basis.NEW,
    ).sign(secret("wallet-spec cosigner one"))
    assert bound.hex() == MULTISIG_KEYS_NEW
    assert (
        txid(bound)
        == "dac875a4c5cdf2ce4efb6f10516eede071edca42e8dd2610b5267c61118de04c"
    )
    started = StartV7(
        MULTISIG_OUTPOINT,
        public(NODE),
        SIGN_HEIGHT,
        SIG_TIME,
        redeem_script=REDEEM_SCRIPT,
    ).sign(secret("wallet-spec cosigner one"))
    assert started.hex() == MULTISIG_START
    assert (
        txid(started)
        == "57c561f748222baa6dd63eabaa2092c3f5b3c7e12951ac267e2c27c2fe127d50"
    )
    delegate = DelegateTxV7(
        MULTISIG_OUTPOINT,
        SIGN_HEIGHT,
        SIG_TIME,
        chosen(),
        redeem_script=REDEEM_SCRIPT,
    ).sign(secret("wallet-spec cosigner two"))
    assert delegate.hex() == MULTISIG_DELEGATE_TX
    assert (
        txid(delegate)
        == "e3a410cc21a8151c75c7d40fe030fcf5ee4c26637c523bc2d0c98426caca311e"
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
