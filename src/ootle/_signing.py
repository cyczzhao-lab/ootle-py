"""Signing layer.

Defines :class:`Signer`, :class:`StealthSpendCrypto`, :class:`StealthSigner`,
and :class:`LocalSigner` — the in-process implementation wrapping an
:class:`OotleSecretKey` that satisfies both :class:`Signer` and
:class:`StealthSigner`. All operations are synchronous.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, Protocol, runtime_checkable

from ootle._types.keys import OotleSecretKey
from ootle.errors import InvalidArgumentError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ootle._crypto import CryptoProvider
    from ootle._types.address import Address

_KEY_BYTES_LEN: Final[int] = 32


def _require_32_bytes(value: object, field_name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != _KEY_BYTES_LEN:
        got = f"{len(value)} bytes" if isinstance(value, bytes) else type(value).__name__
        msg = f"{field_name} must be {_KEY_BYTES_LEN} bytes, got {got}"
        raise InvalidArgumentError(msg)
    return value


def _require_secret_key(value: object) -> OotleSecretKey:
    if not isinstance(value, OotleSecretKey):
        msg = f"secret must be an OotleSecretKey, got {type(value).__name__}"
        raise InvalidArgumentError(msg)
    return value


def _validate_signing_keys(seal_pk: bytes, authorizers: Sequence[bytes]) -> tuple[bytes, ...]:
    _require_32_bytes(seal_pk, "seal_pk")
    return tuple(
        _require_32_bytes(key, f"authorizers[{idx}]") for idx, key in enumerate(authorizers)
    )


class Signer(Protocol):
    """Per-key signing seam used by :class:`ootle.OotleWallet`."""

    def address(self) -> Address:
        """Return the :class:`Address` this signer signs for."""
        ...

    def add_signature(
        self,
        tx_json: str,
        seal_pk: bytes,
        authorizers: Sequence[bytes],
        *,
        crypto: CryptoProvider,
    ) -> str:
        """Add this signer's authorisation committing to ``seal_pk`` and ``authorizers``."""
        ...

    def seal(self, tx_json: str, *, crypto: CryptoProvider) -> str:
        """Seal ``tx_json`` with this signer's secret. Returns sealed JSON."""
        ...


class StealthSpendCrypto(Protocol):
    """Crypto surface needed to sign a spent stealth-input UTXO."""

    def stealth_dh_secret(
        self, network_byte: int, owner_secret: bytes, view_secret: bytes, public_nonce: bytes
    ) -> bytes:
        """Derive the one-time stealth spend scalar ``c + k`` (32 bytes)."""
        ...

    def public_key_from_secret(self, sk: bytes) -> bytes:
        """Return the 32-byte public key of ``sk``."""
        ...

    def add_transaction_signer(
        self, tx_json: str, signer_sk: bytes, seal_pk: bytes, authorizers: Sequence[bytes]
    ) -> str:
        """Add an sr25519 signature from ``signer_sk`` to ``tx_json``."""
        ...


@runtime_checkable
class StealthSigner(Protocol):
    """A :class:`Signer` that can also sign a spent stealth-input UTXO."""

    def stealth_public_key(self, public_nonce: bytes, *, crypto: StealthSpendCrypto) -> bytes:
        """Return the one-time public key for ``public_nonce``, without signing."""
        ...

    def add_stealth_signature(
        self,
        tx_json: str,
        public_nonce: bytes,
        seal_pk: bytes,
        authorizers: Sequence[bytes],
        *,
        crypto: StealthSpendCrypto,
    ) -> str:
        """Sign ``tx_json`` with the one-time key for ``public_nonce``."""
        ...


class LocalSigner:
    """A :class:`Signer` backed by an in-memory :class:`OotleSecretKey`."""

    __slots__ = ("_address_cache", "_secret")

    def __init__(self, secret: OotleSecretKey) -> None:
        self._secret = _require_secret_key(secret)
        self._address_cache: Address | None = None

    def address(self) -> Address:
        """Return the :class:`Address` this signer signs for, cached."""
        if self._address_cache is None:
            self._address_cache = self._secret.to_address()
        return self._address_cache

    def add_signature(
        self,
        tx_json: str,
        seal_pk: bytes,
        authorizers: Sequence[bytes],
        *,
        crypto: CryptoProvider,
    ) -> str:
        """Add an sr25519 signature using the owner secret."""
        validated_auth = _validate_signing_keys(seal_pk, authorizers)
        return crypto.add_transaction_signer(
            tx_json, self._secret.owner_secret, seal_pk, validated_auth
        )

    def seal(self, tx_json: str, *, crypto: CryptoProvider) -> str:
        """Seal the transaction JSON with the owner secret."""
        return crypto.seal_transaction(tx_json, self._secret.owner_secret)

    def stealth_public_key(self, public_nonce: bytes, *, crypto: StealthSpendCrypto) -> bytes:
        """Return the one-time public key for ``public_nonce``."""
        return crypto.public_key_from_secret(self._one_time_secret(public_nonce, crypto))

    def _one_time_secret(self, public_nonce: bytes, crypto: StealthSpendCrypto) -> bytes:
        _require_32_bytes(public_nonce, "public_nonce")
        return crypto.stealth_dh_secret(
            self._secret.network.value,
            self._secret.owner_secret,
            self._secret.view_secret,
            public_nonce,
        )

    def add_stealth_signature(
        self,
        tx_json: str,
        public_nonce: bytes,
        seal_pk: bytes,
        authorizers: Sequence[bytes],
        *,
        crypto: StealthSpendCrypto,
    ) -> str:
        """Add an sr25519 signature from the one-time stealth spend key."""
        validated_auth = _validate_signing_keys(seal_pk, authorizers)
        one_time_secret = self._one_time_secret(public_nonce, crypto)
        return crypto.add_transaction_signer(tx_json, one_time_secret, seal_pk, validated_auth)
