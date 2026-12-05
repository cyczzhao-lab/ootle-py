"""Regression tests for SignatureRequirements and sign_balance_proof invariants."""

from __future__ import annotations

from typing import cast

import pytest

from ootle._crypto._bridge import _abi, load_default_bridge
from ootle._crypto._stealth_provider import StealthCryptoProvider
from ootle._crypto._wasm_provider import WasmCryptoProvider
from ootle._stealth_balance_proof import (
    compact_statement_json,
    sign_balance_proof,
    split_balance_proof_bytes,
)
from ootle._types._tari_constants import TARI_TOKEN
from ootle._types.address import Address, ResourceAddress
from ootle._types.keys import OotleSecretKey
from ootle._types.network import Network
from ootle._types.stealth import (
    Mask,
    Output,
    SignatureRequirements,
    StealthInputsStatement,
    StealthSignerRequirement,
)
from ootle._types.stealth._json import dumps_stable
from ootle.errors import InvalidArgumentError


def _signer_req(seed: int) -> StealthSignerRequirement:
    pk = bytes([seed]) * 32
    addr = Address(
        bech32m=f"otl_loc_seed_{seed:02x}",
        network=Network.LOCAL_NET,
        owner_pk=pk,
        view_pk=pk,
    )
    return StealthSignerRequirement(signer=addr, public_nonce=pk)


def test_other_signers_excludes_explicit_seal_signer_present_in_required_set() -> None:
    s1 = _signer_req(1)
    s2 = _signer_req(2)
    s3 = _signer_req(3)

    spec = SignatureRequirements.new_opt_with_seal_signer([s1, s2, s3], s2)
    assert spec.seal_signer() == s2
    assert list(spec.other_signers()) == [s1, s3]

    single = SignatureRequirements.new_opt_with_seal_signer([s1], s1)
    assert single.seal_signer() == s1
    assert list(single.other_signers()) == []


def test_stealth_signer_requirement_rejects_non_bytes_nonce_and_non_address_signer() -> None:
    addr = _signer_req(1).signer

    with pytest.raises(InvalidArgumentError, match="public_nonce"):
        StealthSignerRequirement(
            signer=addr,
            public_nonce="a" * 32,  # pyright: ignore[reportArgumentType]
        )

    with pytest.raises(InvalidArgumentError, match="public_nonce"):
        StealthSignerRequirement(
            signer=addr,
            public_nonce=bytearray(32),  # pyright: ignore[reportArgumentType]
        )

    with pytest.raises(InvalidArgumentError, match="signer"):
        StealthSignerRequirement(
            signer="otl_loc_bad",  # pyright: ignore[reportArgumentType]
            public_nonce=b"\x01" * 32,
        )


def _wasm_validate_balance_proof(
    public_nonce: bytes,
    signature: bytes,
    inputs_json: str,
    outputs_json: str,
    claims_json: str,
) -> bool:
    bridge = load_default_bridge()
    with bridge.lock:
        np_, nl = _abi.alloc_bytes(bridge, public_nonce)
        sp, sl = _abi.alloc_bytes(bridge, signature)
        ip, il = _abi.alloc_str(bridge, inputs_json)
        op, ol = _abi.alloc_str(bridge, outputs_json)
        cp, cl = _abi.alloc_str(bridge, claims_json)
        ret = bridge.exports["validateBalanceProofSignature"](
            bridge.store, np_, nl, sp, sl, ip, il, op, ol, cp, cl
        )
        assert ret[2] == 0
        return bool(ret[0])


def test_sign_balance_proof_commits_to_covenant_claims_and_validates_inputs() -> None:
    crypto = cast("StealthCryptoProvider", WasmCryptoProvider.load_default())
    recipient = OotleSecretKey.random(Network.LOCAL_NET).to_address()
    out_res = crypto.generate_outputs_statement(
        [Output(destination=recipient, amount=500, resource_address=ResourceAddress(TARI_TOKEN))],
        None,
    )
    inputs_stmt = StealthInputsStatement.new_revealed_only(500)

    claim = {
        "partition_input_index": 0,
        "revealed_amount": 0,
        "signature": {
            "public_nonce": ("00" * 32),
            "signature": ("00" * 32),
        },
    }
    proof = sign_balance_proof(
        crypto,
        input_mask=Mask(b"\x00" * 32),
        output_mask=out_res.output_mask,
        inputs_statement=inputs_stmt,
        outputs_statement=out_res.statement,
        covenant_claims=[claim],
    )

    inputs_json = compact_statement_json(inputs_stmt.to_json())
    outputs_json = compact_statement_json(out_res.statement.to_json())
    claims_json = dumps_stable([claim]).decode("utf-8")

    assert _wasm_validate_balance_proof(
        proof.public_nonce, proof.signature, inputs_json, outputs_json, claims_json
    )
    assert not _wasm_validate_balance_proof(
        proof.public_nonce, proof.signature, inputs_json, outputs_json, "[]"
    )

    with pytest.raises(InvalidArgumentError, match="covenant_claims"):
        sign_balance_proof(
            crypto,
            input_mask=Mask(b"\x00" * 32),
            output_mask=out_res.output_mask,
            inputs_statement=inputs_stmt,
            outputs_statement=out_res.statement,
            covenant_claims="[]",  # pyright: ignore[reportArgumentType]
        )

    with pytest.raises(InvalidArgumentError, match="bytes"):
        split_balance_proof_bytes("a" * 64)  # pyright: ignore[reportArgumentType]
