"""A delegate's commands, run as a user runs them."""

import hashlib
import json
from pathlib import Path

import base58
from typer.testing import CliRunner

from flux_node_signer.__main__ import app
from flux_node_signer.crypto import SECP256K1_ORDER

OUTPOINT = "3a27e50730bbcd1b69caa14a80e829be896aa981d35ca625266a59012dbc2d05:0"
DELEGATE_LINK = (
    "FLUXBND1 02ff0861fdbe700295c487fdc2ccc4b54085ef363eb59bbc9432be0a2055806142 "
    "0ce009641ca80f220d99b9e0f56e0852bc24ef2d9e8be1d373c502f5193f17d8014174ac639ebcfc"
    "e65de600adce80f490e511727945e027b6d304a4d454967f "
    "3a27e50730bbcd1b69caa14a80e829be896aa981d35ca625266a59012dbc2d05:0"
)


def key_file(directory: Path, seed: str) -> Path:
    """An unencrypted key file holding the key of the specification's seed."""
    number = int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big")
    secret = (number % (SECP256K1_ORDER - 1) + 1).to_bytes(32, "big")
    path = directory / "delegate.key"
    path.write_text(base58.b58encode_check(b"\x80" + secret + b"\x01").decode())
    return path


def test_delegate_link_prints_the_link_as_one_json_document(tmp_path: Path) -> None:
    key = key_file(tmp_path, "wallet-spec bind delegate")
    result = CliRunner().invoke(
        app, ["delegate-link", OUTPOINT, "--key-file", str(key)]
    )
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    assert document["line"] == DELEGATE_LINK
    assert document["delegatekey"] == DELEGATE_LINK.split(" ")[1]
    assert document["fingerprint"] == "9c34 af45 edef 87cd e432 209c 54cd 5d05"
    assert document["outpoints"] == [OUTPOINT]


def test_a_bad_outpoint_is_an_error_and_prints_no_document(tmp_path: Path) -> None:
    key = key_file(tmp_path, "wallet-spec bind delegate")
    result = CliRunner().invoke(
        app, ["delegate-link", "nonsense", "--key-file", str(key)]
    )
    assert result.exit_code == 1 and result.stdout == ""
    assert "not an outpoint" in result.stderr


def test_view_wants_the_delegate_key_one_way() -> None:
    result = CliRunner().invoke(app, ["view", OUTPOINT])
    assert result.exit_code == 1 and "one of them" in result.stderr


def test_there_is_one_start_command() -> None:
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    names = [line.split()[1] for line in result.stdout.splitlines() if "│ " in line]
    assert names.count("start") == 1
    assert not {"restart", "batch", "build"} & set(names)


def test_the_transport_is_the_api_or_a_fluxds_rpc() -> None:
    result = CliRunner().invoke(app, ["view", OUTPOINT, "--help"])
    assert "--transport" in result.stdout and "--api-url" in result.stdout
    result = CliRunner().invoke(
        app,
        [
            "view",
            OUTPOINT,
            "--delegate-key",
            "02" + "11" * 32,
            "--transport",
            "carrier",
        ],
    )
    assert result.exit_code == 1 and "api or rpc" in result.stderr
