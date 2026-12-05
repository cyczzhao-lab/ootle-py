"""Regression tests for OotlePublicKey, OotleSecretKey, and LocalSigner guards."""

from __future__ import annotations

import pytest

from ootle._signing import LocalSigner
from ootle._types.keys import OotlePublicKey, OotleSecretKey
from ootle._types.network import Network
from ootle.errors import InvalidArgumentError
from tests._helpers.crypto import MockCryptoProvider


def test_ootle_public_key_enforces_32_byte_bytes() -> None:
    valid = b"\x11" * 32
    with pytest.raises(InvalidArgumentError, match="owner_pk"):
        OotlePublicKey(owner_pk=b"\x11" * 31, view_pk=valid)
    with pytest.raises(InvalidArgumentError, match="view_pk"):
        OotlePublicKey(owner_pk=valid, view_pk=b"\x11" * 33)
    with pytest.raises(InvalidArgumentError, match="owner_pk"):
        OotlePublicKey(
            owner_pk="a" * 32,  # pyright: ignore[reportArgumentType]
            view_pk=valid,
        )
    with pytest.raises(InvalidArgumentError, match="view_pk"):
        OotlePublicKey(
            owner_pk=valid,
            view_pk=bytearray(32),  # pyright: ignore[reportArgumentType]
        )


def test_ootle_secret_key_enforces_network_and_32_byte_secrets() -> None:
    valid = b"\x22" * 32
    with pytest.raises(InvalidArgumentError, match="network"):
        OotleSecretKey(
            network=0x10,  # pyright: ignore[reportArgumentType]
            owner_secret=valid,
            view_secret=valid,
        )
    with pytest.raises(InvalidArgumentError, match="network"):
        OotleSecretKey.random(
            "localnet",  # pyright: ignore[reportArgumentType]
            crypto=MockCryptoProvider(),
        )
    with pytest.raises(InvalidArgumentError, match="owner_secret"):
        OotleSecretKey(network=Network.LOCAL_NET, owner_secret=b"\x22" * 16, view_secret=valid)
    with pytest.raises(InvalidArgumentError, match="view_secret"):
        OotleSecretKey(
            network=Network.LOCAL_NET,
            owner_secret=valid,
            view_secret="b" * 32,  # pyright: ignore[reportArgumentType]
        )


def test_local_signer_validates_secret_and_key_boundaries() -> None:
    with pytest.raises(InvalidArgumentError, match="OotleSecretKey"):
        LocalSigner("not-a-secret")  # pyright: ignore[reportArgumentType]

    mock = MockCryptoProvider()
    sk = OotleSecretKey(
        network=Network.LOCAL_NET,
        owner_secret=b"\x01" * 32,
        view_secret=b"\x02" * 32,
    )
    signer = LocalSigner(sk)
    valid_pk = b"\x33" * 32
    valid_auth = (b"\x44" * 32,)

    with pytest.raises(InvalidArgumentError, match="seal_pk"):
        signer.add_signature("{}", b"\x33" * 31, valid_auth, crypto=mock)
    with pytest.raises(InvalidArgumentError, match="authorizer"):
        signer.add_signature("{}", valid_pk, (b"\x44" * 31,), crypto=mock)
    with pytest.raises(InvalidArgumentError, match="authorizer"):
        signer.add_signature(
            "{}",
            valid_pk,
            ("x" * 32,),  # pyright: ignore[reportArgumentType]
            crypto=mock,
        )

    with pytest.raises(InvalidArgumentError, match="public_nonce"):
        signer.stealth_public_key(b"\x55" * 31, crypto=mock)
    with pytest.raises(InvalidArgumentError, match="public_nonce"):
        signer.add_stealth_signature("{}", b"\x55" * 31, valid_pk, valid_auth, crypto=mock)
    with pytest.raises(InvalidArgumentError, match="seal_pk"):
        signer.add_stealth_signature("{}", valid_pk, b"\x33" * 31, valid_auth, crypto=mock)
    with pytest.raises(InvalidArgumentError, match="authorizer"):
        signer.add_stealth_signature("{}", valid_pk, valid_pk, (b"\x44" * 31,), crypto=mock)
