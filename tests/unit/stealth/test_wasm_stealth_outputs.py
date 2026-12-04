"""Real-WASM stealth provider: output statements, balance proof, validation."""

from __future__ import annotations

import json

import pytest

from ootle._crypto._stealth_provider import StealthOutputsStatementResult
from ootle._crypto._wasm_provider import WasmCryptoProvider
from ootle._types.address import Address, ResourceAddress
from ootle._types.network import Network
from ootle._types.stealth import (
    BalanceProofSignature,
    Mask,
    Output,
    RevealedOutput,
    StealthInputsStatement,
    StealthTransferStatement,
)
from ootle.errors import CryptoBridgeError
from tests._helpers.stealth import REVEALED_RECEIVER

from ._wasm_witness import output_witness, outputs_statement

_RESOURCE = ResourceAddress("resource_" + "01" * 32)


def _make_output(
    provider: WasmCryptoProvider,
    amount: int,
    *,
    pay_to: dict[str, object] | None = None,
    utxo_tag: int | None = None,
) -> Output:
    owner_sk, view_sk = provider.generate_ootle_secret_key()
    owner_pk, view_pk = provider.ootle_public_key_from_secret(owner_sk, view_sk)
    dest = Address.from_keys(owner_pk, view_pk, Network.LOCAL_NET, crypto=provider)
    resolved_pay_to: dict[str, object] = {"StealthPublicKey": {}} if pay_to is None else pay_to
    return Output(dest, amount, _RESOURCE, pay_to=resolved_pay_to, utxo_tag=utxo_tag)


def _single_witness(provider: WasmCryptoProvider, amount: int) -> StealthOutputsStatementResult:
    mask, _ = provider.generate_keypair()
    _, nonce = provider.generate_keypair()
    _, spend = provider.generate_keypair()
    witness = output_witness(mask=mask, sender_nonce=nonce, spend_pk=spend, amount=amount)
    return outputs_statement(provider, [witness])


def test_generate_outputs_statement_round_trips(provider: WasmCryptoProvider) -> None:
    """A statement built from a real Output validates as a balanced transfer."""
    result = provider.generate_outputs_statement(
        specs=[_make_output(provider, 1000)], revealed_output=None
    )
    assert isinstance(result, StealthOutputsStatementResult)
    assert len(result.statement.outputs) == 1
    assert len(result.output_mask.raw) == 32
    assert result.statement.agg_range_proof  # non-empty bulletproof
    raw = provider.generate_balance_proof_signature(
        input_mask=Mask(bytes(32)),
        output_mask=result.output_mask,
        inputs_statement_json=json.dumps({"inputs": [], "revealed_amount": 1000}),
        outputs_statement_json=json.dumps(result.statement.to_json()),
        covenant_claims_json="[]",
    )
    transfer = StealthTransferStatement(
        inputs_statement=StealthInputsStatement.new_revealed_only(1000),
        outputs_statement=result.statement,
        balance_proof=BalanceProofSignature(public_nonce=raw[:32], signature=raw[32:]),
    )
    provider.validate_transfer(transfer)


def test_generate_outputs_statement_empty(provider: WasmCryptoProvider) -> None:
    revealed = RevealedOutput(100, REVEALED_RECEIVER)
    result = provider.generate_outputs_statement(specs=(), revealed_output=revealed)
    assert result.statement.outputs == ()
    assert result.statement.revealed_output == revealed


def test_generate_outputs_statement_reveals_above_u64_max(provider: WasmCryptoProvider) -> None:
    """Revealed amounts take the full ``Amount`` width (upstream 0.57)."""
    revealed = RevealedOutput(2**64 + 7, REVEALED_RECEIVER)
    result = provider.generate_outputs_statement(specs=(), revealed_output=revealed)
    assert result.statement.revealed_output == revealed


def test_generate_outputs_statement_honours_access_rule(provider: WasmCryptoProvider) -> None:
    """``PayTo::AccessRule`` gates the output on a condition tree, not a key (TIP-0006)."""
    output = _make_output(provider, 500, pay_to={"AccessRule": "AllowAll"})
    result = provider.generate_outputs_statement(specs=[output], revealed_output=None)
    auth = result.statement.outputs[0].auth
    assert set(auth) == {"Script"}
    assert len(bytes.fromhex(auth["Script"])) == 32


@pytest.mark.parametrize(
    "pay_to",
    [
        {"Conditions": [[{"Builtin": {"AfterEpoch": 500}}]]},
        {"TemplateFunction": {"template": "00" * 32, "function": "check", "args": []}},
    ],
)
def test_generate_outputs_statement_honours_script_pay_to_variants(
    provider: WasmCryptoProvider,
    pay_to: dict[str, object],
) -> None:
    """``PayTo::Conditions`` and ``PayTo::TemplateFunction`` must commit a Script root."""
    output = _make_output(provider, 500, pay_to=pay_to)
    result = provider.generate_outputs_statement(specs=[output], revealed_output=None)
    auth = result.statement.outputs[0].auth
    assert set(auth) == {"Script"}
    assert len(bytes.fromhex(auth["Script"])) == 32


@pytest.mark.parametrize("bad_pay_to", [{}, {"UnknownVariant": {}}])
def test_generate_outputs_statement_rejects_malformed_pay_to(
    provider: WasmCryptoProvider,
    bad_pay_to: dict[str, object],
) -> None:
    """Non-default malformed ``pay_to`` dicts fail fast rather than falling back to a key."""
    output = _make_output(provider, 500, pay_to=bad_pay_to)
    with pytest.raises(CryptoBridgeError):
        provider.generate_outputs_statement(specs=[output], revealed_output=None)


def test_generate_outputs_statement_preserves_explicit_utxo_tag(
    provider: WasmCryptoProvider,
) -> None:
    """Explicit ``Output.utxo_tag`` overrides the KDF-derived tag and still validates."""
    outputs = [_make_output(provider, 400, utxo_tag=0), _make_output(provider, 600, utxo_tag=999)]
    result = provider.generate_outputs_statement(specs=outputs, revealed_output=None)
    assert [o.tag for o in result.statement.outputs] == [0, 999]
    raw_sig = provider.generate_balance_proof_signature(
        Mask(bytes(32)),
        result.output_mask,
        json.dumps({"inputs": [], "revealed_amount": 1000}),
        json.dumps(result.statement.to_json()),
        "[]",
    )
    provider.validate_transfer(_build_transfer(raw_sig, 1000, result))


def test_outputs_statement_aggregates_single_witness(provider: WasmCryptoProvider) -> None:
    mask, _ = provider.generate_keypair()
    _, nonce = provider.generate_keypair()
    _, spend = provider.generate_keypair()
    result = outputs_statement(
        provider, [output_witness(mask=mask, sender_nonce=nonce, spend_pk=spend, amount=1000)]
    )
    assert isinstance(result, StealthOutputsStatementResult)
    # The aggregate of a single witness mask is that mask.
    assert result.output_mask == Mask(mask)
    assert len(result.statement.outputs) == 1
    assert result.statement.agg_range_proof  # non-empty bulletproof


def test_generate_balance_proof_signature_returns_64_bytes(
    provider: WasmCryptoProvider,
) -> None:
    result = _single_witness(provider, 1000)
    sig = provider.generate_balance_proof_signature(
        input_mask=Mask(bytes(32)),
        output_mask=result.output_mask,
        inputs_statement_json=json.dumps({"inputs": [], "revealed_amount": 1000}),
        outputs_statement_json=json.dumps(result.statement.to_json()),
        covenant_claims_json="[]",
    )
    assert len(sig) == 64


def _build_transfer(
    raw_sig: bytes,
    revealed_input: int,
    result: StealthOutputsStatementResult,
) -> StealthTransferStatement:
    return StealthTransferStatement(
        inputs_statement=StealthInputsStatement.new_revealed_only(revealed_input),
        outputs_statement=result.statement,
        balance_proof=BalanceProofSignature(public_nonce=raw_sig[:32], signature=raw_sig[32:]),
    )


def test_validate_transfer_accepts_valid_rejects_tampered(
    provider: WasmCryptoProvider,
) -> None:
    result = _single_witness(provider, 1000)
    raw_sig = provider.generate_balance_proof_signature(
        input_mask=Mask(bytes(32)),
        output_mask=result.output_mask,
        inputs_statement_json=json.dumps({"inputs": [], "revealed_amount": 1000}),
        outputs_statement_json=json.dumps(result.statement.to_json()),
        covenant_claims_json="[]",
    )
    provider.validate_transfer(_build_transfer(raw_sig, 1000, result))

    # Tampering with the revealed amount breaks the balance proof.
    with pytest.raises(CryptoBridgeError):
        provider.validate_transfer(_build_transfer(raw_sig, 999, result))
