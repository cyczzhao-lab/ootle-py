"""Regression tests for client timeout bounds and builder network guards."""

from __future__ import annotations

import pytest
from pytest_httpx import HTTPXMock

from ootle._async._transport import AsyncIndexerTransport
from ootle._async.client import AsyncOotleClient
from ootle._signing import LocalSigner
from ootle._types.keys import OotleSecretKey
from ootle._types.network import Network
from ootle.errors import InvalidArgumentError
from ootle.wallet import OotleWallet

from ._helpers import mock_network


@pytest.mark.parametrize(
    "bad_timeout",
    [
        0,
        0.0,
        -1.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        "60.0",
    ],
)
async def test_connect_and_init_reject_invalid_transaction_timeout(bad_timeout: object) -> None:
    with pytest.raises(InvalidArgumentError, match="transaction_timeout"):
        AsyncOotleClient.connect(
            "http://idx",
            transaction_timeout=bad_timeout,  # pyright: ignore[reportArgumentType]
        )

    transport = AsyncIndexerTransport("http://idx")
    try:
        with pytest.raises(InvalidArgumentError, match="transaction_timeout"):
            AsyncOotleClient(
                transport,
                transaction_timeout=bad_timeout,  # pyright: ignore[reportArgumentType]
            )
    finally:
        await transport.aclose()


async def test_mutating_transaction_timeout_validates_and_normalizes(
    httpx_mock: HTTPXMock,
) -> None:
    mock_network(httpx_mock)
    async with AsyncOotleClient.connect("http://idx") as client:
        client.transaction_timeout = 15
        assert client.transaction_timeout == 15.0
        assert isinstance(client.transaction_timeout, float)

        for bad in (0.0, -5.0, float("nan"), float("inf"), True):
            with pytest.raises(InvalidArgumentError, match="transaction_timeout"):
                client.transaction_timeout = bad  # pyright: ignore[reportAttributeAccessIssue]
        assert client.transaction_timeout == 15.0


async def test_builder_default_signer_rejects_cross_network_wallet(
    httpx_mock: HTTPXMock,
) -> None:
    mock_network(httpx_mock)
    esmeralda_sk = OotleSecretKey.random(Network.ESMERALDA)
    wallet = OotleWallet(LocalSigner(esmeralda_sk))

    async with AsyncOotleClient.connect("http://idx", wallet=wallet) as client:
        assert client.network == Network.LOCAL_NET
        with pytest.raises(InvalidArgumentError, match="network"):
            _ = client.account().default_signer_address
        with pytest.raises(InvalidArgumentError, match="network"):
            client.faucet().take_funds()
