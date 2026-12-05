"""Shared balance-proof helpers for stealth transfers.

Pure, synchronous functions shared by the async authorizer
(:mod:`ootle._async.stealth.authorizer`, which offloads the crypto call onto a
worker thread) and the faucet stealth path
(:func:`ootle._wallet_stealth.generate_outputs_statement`, which is sync). They
live outside the ``_async`` tree so the sync wallet path can reuse them without
an unasync round-trip; the crypto call itself is synchronous behind the WASM
lock (callers in async contexts wrap it in ``offload``).

Mirrors the balance-proof half of Rust ``StealthTransfer::prepare``
(:file:`crates/wallet/ootle-rs/src/stealth/builder.rs`).
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from ootle._types.stealth import BalanceProofSignature
from ootle._types.stealth._json import dumps_stable
from ootle.errors import InvalidArgumentError

if TYPE_CHECKING:
    from ootle._crypto._stealth_provider import StealthCryptoProvider
    from ootle._types.stealth import Mask, StealthInputsStatement, StealthOutputsStatement


_BALANCE_PROOF_LEN = 64
_NO_COVENANT_CLAIMS = "[]"


def compact_statement_json(payload: dict[str, Any]) -> str:
    """Encode a balance-proof statement dict via the canonical stable encoder."""
    return dumps_stable(payload).decode("utf-8")


def _encode_covenant_claims(covenant_claims: object) -> str:
    if isinstance(covenant_claims, str | bytes | bytearray) or not isinstance(
        covenant_claims, Sequence
    ):
        msg = f"covenant_claims must be a sequence of claims, got {type(covenant_claims).__name__}"
        raise InvalidArgumentError(msg)
    items = list(covenant_claims)  # pyright: ignore[reportUnknownVariableType,reportUnknownArgumentType]
    if not items:
        return _NO_COVENANT_CLAIMS
    return dumps_stable(items).decode("utf-8")


def _require_proof_bytes(raw: object) -> bytes:
    if not isinstance(raw, bytes):
        msg = f"balance proof signature must be bytes, got {type(raw).__name__}"
        raise InvalidArgumentError(msg)
    if len(raw) != _BALANCE_PROOF_LEN:
        msg = f"balance proof signature must be {_BALANCE_PROOF_LEN} bytes, got {len(raw)}"
        raise InvalidArgumentError(msg)
    return raw


def split_balance_proof_bytes(raw: bytes) -> BalanceProofSignature:
    """Split a 64-byte flat signature into ``(public_nonce, signature)``."""
    checked = _require_proof_bytes(raw)
    return BalanceProofSignature(public_nonce=checked[:32], signature=checked[32:])


def sign_balance_proof(
    crypto: StealthCryptoProvider,
    *,
    input_mask: Mask,
    output_mask: Mask,
    inputs_statement: StealthInputsStatement,
    outputs_statement: StealthOutputsStatement,
    covenant_claims: Sequence[Any] = (),
) -> BalanceProofSignature:
    """Sign the ``inputs == outputs`` balance proof for a stealth transfer."""
    claims_json = _encode_covenant_claims(covenant_claims)
    raw = crypto.generate_balance_proof_signature(
        input_mask=input_mask,
        output_mask=output_mask,
        inputs_statement_json=compact_statement_json(inputs_statement.to_json()),
        outputs_statement_json=compact_statement_json(outputs_statement.to_json()),
        covenant_claims_json=claims_json,
    )
    return split_balance_proof_bytes(raw)
