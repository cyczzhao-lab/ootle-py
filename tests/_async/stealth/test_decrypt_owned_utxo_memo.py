"""Recipient memo recovery on ``AsyncOotleClient.decrypt_owned_utxo``."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ootle import OotleSecretKey
from ootle._crypto._wasm_provider import WasmCryptoProvider
from ootle._types.network import Network
from ootle._types.stealth import Output
from ootle._types.substate import Substate, SubstateId, UnknownSubstateValue

from ._builder_helpers import RESOURCE, make_client

if TYPE_CHECKING:
    from pytest_httpx import HTTPXMock


def _mint_owned_utxo_with_memo(
    provider: WasmCryptoProvider,
    secret: OotleSecretKey,
    amount: int,
    memo: dict[str, Any],
) -> Substate:
    dest = secret.to_address(crypto=provider)
    spec = Output(destination=dest, amount=amount, resource_address=RESOURCE, memo=memo)
    minted = provider.generate_outputs_statement([spec], revealed_output=None).statement.outputs[0]
    resource_hex = str(RESOURCE).removeprefix("resource_")
    commitment_hex = minted.output.commitment.hex()
    body: dict[str, Any] = {
        "public_nonce": minted.output.sender_public_nonce.hex(),
        "encrypted_data": minted.output.encrypted_data.to_json(),
        "minimum_value_promise": minted.output.minimum_value_promise,
        "viewable_balance": None,
    }
    return Substate(
        id=SubstateId(opaque=f"utxo_{resource_hex}_{commitment_hex}"),
        version=0,
        value=UnknownSubstateValue(
            discriminator="Utxo",
            raw={
                "Utxo": {
                    "output": {"output": body, "auth": minted.auth, "tag": minted.tag},
                    "is_frozen": False,
                }
            },
        ),
    )


async def test_decrypt_owned_utxo_recovers_memo_by_default_and_honours_skip_memo(
    httpx_mock: HTTPXMock,
) -> None:
    provider = WasmCryptoProvider.load_default()
    recipient = OotleSecretKey.random(Network.LOCAL_NET, crypto=provider)
    utxo = _mint_owned_utxo_with_memo(provider, recipient, 1_234, {"Message": "invoice-42"})

    client = await make_client(httpx_mock, crypto=provider)
    try:
        decrypted = await client.decrypt_owned_utxo(recipient.view_secret, utxo)
        assert decrypted is not None
        assert decrypted.value == 1_234
        assert decrypted.memo == b'{"Message":"invoice-42"}'

        skipped = await client.decrypt_owned_utxo(recipient.view_secret, utxo, skip_memo=True)
        assert skipped is not None
        assert skipped.value == 1_234
        assert skipped.memo is None
    finally:
        await client.aclose()
