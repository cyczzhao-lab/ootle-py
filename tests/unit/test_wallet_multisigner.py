"""``OotleWallet`` registration, default tracking, sealing, and errors."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from ootle._crypto import CryptoProvider

if TYPE_CHECKING:
    from collections.abc import Sequence
from ootle._signing import LocalSigner
from ootle._types.address import Address
from ootle._types.keys import OotleSecretKey
from ootle._types.network import Network
from ootle._types.transaction import (
    TransactionRequest,
    UnsignedTransaction,
)
from ootle.errors import (
    DefaultSignerNotSetError,
    InvalidArgumentError,
    KeyProviderNotFoundError,
)
from ootle.wallet import OotleWallet
from tests._helpers.crypto import MockCryptoProvider
from tests._helpers.signer import StubSigner


def _addr(crypto: CryptoProvider, marker: int) -> Address:
    """Build a synthetic Address through the (deterministic) mock bridge."""
    return Address.from_keys(
        owner_pk=bytes([marker]) * 32,
        view_pk=b"\x77" * 32,
        network=Network.LOCAL_NET,
        crypto=crypto,
    )


def test_construction_with_default_seeds_default_address() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet(StubSigner(addr=addr, label="a"))
    assert wallet.default_address == addr


def test_register_does_not_override_existing_default() -> None:
    crypto = MockCryptoProvider()
    addr_a = _addr(crypto, 0x01)
    addr_b = _addr(crypto, 0x02)
    wallet = OotleWallet(StubSigner(addr=addr_a, label="a"))
    wallet.register(StubSigner(addr=addr_b, label="b"))
    assert wallet.default_address == addr_a


def test_set_default_changes_default() -> None:
    crypto = MockCryptoProvider()
    addr_a = _addr(crypto, 0x01)
    addr_b = _addr(crypto, 0x02)
    wallet = OotleWallet(StubSigner(addr=addr_a, label="a"))
    wallet.register(StubSigner(addr=addr_b, label="b"))
    wallet.set_default(addr_b)
    assert wallet.default_address == addr_b


def test_signers_view_is_read_only() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet(StubSigner(addr=addr, label="a"))
    view = wallet.signers
    with pytest.raises(TypeError):
        view[addr] = StubSigner(addr=addr, label="x")  # pyright: ignore[reportIndexIssue]  # asserting read-only mapping rejects assignment


def test_default_address_raises_when_empty() -> None:
    wallet = OotleWallet()
    with pytest.raises(DefaultSignerNotSetError):
        _ = wallet.default_address


def test_set_default_unknown_raises_key_provider_not_found() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet()
    with pytest.raises(KeyProviderNotFoundError):
        wallet.set_default(addr)


def test_seal_with_no_transaction_raises_invalid_argument() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet(StubSigner(addr=addr, label="a"))
    with pytest.raises(InvalidArgumentError):
        wallet.seal(TransactionRequest(), crypto=crypto)


def test_seal_with_no_signers_raises_default_signer_not_set() -> None:
    crypto = MockCryptoProvider()
    request = TransactionRequest().with_transaction(UnsignedTransaction(json="tx"))
    wallet = OotleWallet()
    with pytest.raises(DefaultSignerNotSetError):
        wallet.seal(request, crypto=crypto)


def test_seal_calls_default_seal_only_for_single_signer() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet(StubSigner(addr=addr, label="a"))
    request = TransactionRequest().with_transaction(UnsignedTransaction(json="tx"))
    sealed = wallet.seal(request, crypto=crypto)
    assert sealed.json == "sealed(a):tx"


def test_seal_co_signs_then_seals_for_two_signers() -> None:
    crypto = MockCryptoProvider()
    addr_a = _addr(crypto, 0x01)
    addr_b = _addr(crypto, 0x02)
    wallet = OotleWallet(StubSigner(addr=addr_a, label="a"))
    wallet.register(StubSigner(addr=addr_b, label="b"))
    request = TransactionRequest().with_transaction(UnsignedTransaction(json="tx"))
    sealed = wallet.seal(request, crypto=crypto)
    # Default `a` seals; non-default `b` add_signatures first, committing
    # to `a`'s owner_pk as the seal_pk (regression for bug 01 — must NOT
    # be `b`'s own pk).
    assert sealed.json == "sealed(a):tx|sig(b,seal=01,auth=[02])"


def test_seal_passes_default_pk_not_signer_pk_as_seal_pk() -> None:
    """Regression for bug 01 (seal path).

    The auxiliary signer's ``add_signature`` must receive the *default*
    signer's owner_pk, not its own — otherwise the indexer rejects the
    envelope with "invalid signature".
    """
    crypto = MockCryptoProvider()
    addr_a = _addr(crypto, 0x01)
    addr_b = _addr(crypto, 0x02)
    wallet = OotleWallet(StubSigner(addr=addr_a, label="a"))
    wallet.register(StubSigner(addr=addr_b, label="b"))
    request = TransactionRequest().with_transaction(UnsignedTransaction(json="tx"))
    sealed = wallet.seal(request, crypto=crypto)
    assert "seal=01" in sealed.json
    assert "seal=02" not in sealed.json


def test_authorize_returns_authorization() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet(StubSigner(addr=addr, label="a"))
    auth = wallet.authorize(
        addr, UnsignedTransaction(json="tx"), authorizers=[addr.owner_pk], crypto=crypto
    )
    assert auth.json == "tx|sig(a,seal=01,auth=[01])"


def test_authorize_commits_to_default_seal_pk() -> None:
    """Regression for bug 01 (authorize path).

    ``authorize`` must commit to the default signer's owner_pk, not the
    signer-being-authorised's pk.
    """
    crypto = MockCryptoProvider()
    addr_a = _addr(crypto, 0x01)
    addr_b = _addr(crypto, 0x02)
    wallet = OotleWallet(StubSigner(addr=addr_a, label="a"))
    wallet.register(StubSigner(addr=addr_b, label="b"))
    auth = wallet.authorize(
        addr_b, UnsignedTransaction(json="tx"), authorizers=[addr_b.owner_pk], crypto=crypto
    )
    assert auth.json == "tx|sig(b,seal=01,auth=[02])"


def test_authorize_unknown_address_raises() -> None:
    crypto = MockCryptoProvider()
    addr = _addr(crypto, 0x01)
    wallet = OotleWallet()
    with pytest.raises(KeyProviderNotFoundError):
        wallet.authorize(addr, UnsignedTransaction(json="tx"), authorizers=(), crypto=crypto)


def test_local_signer_can_be_registered_with_real_bridge(
    crypto: CryptoProvider,
) -> None:
    """Smoke check: a real ``LocalSigner`` registers and exposes its address."""
    sk = OotleSecretKey.random(Network.LOCAL_NET, crypto=crypto)
    signer = LocalSigner(sk)
    wallet = OotleWallet(signer)
    assert wallet.default_address == signer.address()
    assert signer.address() in wallet.signers


@pytest.mark.parametrize("use_authorizer_variant", [False, True])
def test_seal_adds_default_authorization_when_main_signer_not_seal_signer(
    crypto: CryptoProvider, use_authorizer_variant: bool
) -> None:
    """Mirrors Rust ``unauthorized_seal_signer_adds_default_authorization_in_canonical_order``."""
    sk_a = OotleSecretKey.random(Network.LOCAL_NET, crypto=crypto)
    sk_b = OotleSecretKey.random(Network.LOCAL_NET, crypto=crypto)
    signer_a = LocalSigner(sk_a)
    signer_b = LocalSigner(sk_b)
    wallet = OotleWallet(signer_a)
    wallet.register(signer_b)

    pk_a_hex = signer_a.address().owner_pk.hex()
    pk_b_hex = signer_b.address().owner_pk.hex()
    main_signer: object = {"Authorizer": pk_a_hex} if use_authorizer_variant else "None"
    unsigned_body: dict[str, object] = {
        "network": Network.LOCAL_NET.value,
        "fee_instructions": [],
        "instructions": [],
        "inputs": [],
        "min_epoch": None,
        "max_epoch": 100,
        "main_signer": main_signer,
        "dry_run": False,
        "blobs": [],
        "nonce": 0,
    }
    req = TransactionRequest(transaction=UnsignedTransaction(json=json.dumps(unsigned_body)))
    sealed = wallet.seal(req, crypto=crypto)
    doc = json.loads(sealed.json)["V2"]
    sig_pks = [s["public_key"] for s in doc["body"]["signatures"]]
    assert sig_pks == sorted([pk_a_hex, pk_b_hex])
    assert crypto.bor_encode_transaction(sealed.json)


def test_seal_does_not_resign_already_authorized_cosigner(crypto: CryptoProvider) -> None:
    """Pre-authorized co-signers in ``request.authorizations`` are not invoked a second time."""
    sk_a = OotleSecretKey.random(Network.LOCAL_NET, crypto=crypto)
    sk_b = OotleSecretKey.random(Network.LOCAL_NET, crypto=crypto)
    signer_a = LocalSigner(sk_a)
    inner_b = LocalSigner(sk_b)
    calls = 0

    class _CountingSigner:
        def address(self) -> Address:
            return inner_b.address()

        def add_signature(
            self,
            tx_json: str,
            seal_pk: bytes,
            authorizers: Sequence[bytes],
            *,
            crypto: CryptoProvider,
        ) -> str:
            nonlocal calls
            calls += 1
            return inner_b.add_signature(tx_json, seal_pk, authorizers, crypto=crypto)

        def seal(self, tx_json: str, *, crypto: CryptoProvider) -> str:
            return inner_b.seal(tx_json, crypto=crypto)

    wallet = OotleWallet(signer_a)
    wallet.register(_CountingSigner())

    unsigned_body: dict[str, object] = {
        "network": Network.LOCAL_NET.value,
        "fee_instructions": [],
        "instructions": [],
        "inputs": [],
        "min_epoch": None,
        "max_epoch": 100,
        "main_signer": "SealSigner",
        "dry_run": False,
        "blobs": [],
        "nonce": 0,
    }
    unsigned = UnsignedTransaction(json=json.dumps(unsigned_body))
    auth_b = wallet.authorize(
        inner_b.address(),
        unsigned,
        authorizers=[inner_b.address().owner_pk],
        crypto=crypto,
    )
    assert calls == 1
    pre_sig = json.loads(auth_b.json)["signatures"][0]["signature"]

    sealed = wallet.seal(
        TransactionRequest(transaction=unsigned).add_authorization(auth_b),
        crypto=crypto,
    )
    assert calls == 1
    post_sigs = json.loads(sealed.json)["V2"]["body"]["signatures"]
    assert len(post_sigs) == 1
    assert post_sigs[0]["signature"] == pre_sig


def test_seal_handles_non_dict_and_wrapped_json_in_main_signer_check() -> None:
    crypto = MockCryptoProvider()
    addr_a = _addr(crypto, 0x01)
    wallet = OotleWallet(StubSigner(addr=addr_a, label="a"))
    # Non-dict JSON defaults to seal-signer authorized.
    sealed_arr = wallet.seal(
        TransactionRequest(transaction=UnsignedTransaction(json="[]")), crypto=crypto
    )
    assert sealed_arr.json == "sealed(a):[]"
    # Wrapped UnsealedTransactionV1 JSON with main_signer="None" adds default authorization.
    wrapped = json.dumps({"transaction": {"main_signer": "None"}, "signatures": []})
    sealed_wrapped = wallet.seal(
        TransactionRequest(transaction=UnsignedTransaction(json=wrapped)), crypto=crypto
    )
    assert "sig(a,seal=01,auth=[01])" in sealed_wrapped.json
