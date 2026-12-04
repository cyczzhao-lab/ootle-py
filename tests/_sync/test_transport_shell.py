"""Transport shell — connection lifecycle + error mapping."""

from __future__ import annotations

import pytest
from httpx import (
    Client,
    DecodingError,
    InvalidURL,
    NetworkError,
    RemoteProtocolError,
    TimeoutException,
)
from pytest_httpx import HTTPXMock

from ootle import OotleClient
from ootle._sync._transport import IndexerTransport
from ootle.errors import IndexerClientError


def test_request_round_trips(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url="http://idx/foo", json={"ok": True})
    with IndexerTransport("http://idx") as transport:
        resp = transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert resp is not None
    assert resp.json() == {"ok": True}


def test_4xx_maps_to_indexer_client_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        url="http://idx/foo",
        status_code=400,
        text="bad request body",
    )
    with IndexerTransport("http://idx") as transport:
        with pytest.raises(IndexerClientError) as exc:
            transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert exc.value.status == 400
    assert exc.value.body == "bad request body"
    assert exc.value.url == "http://idx/foo"


def test_5xx_maps_to_indexer_client_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url="http://idx/foo", status_code=503, text="busy")
    with IndexerTransport("http://idx") as transport:
        with pytest.raises(IndexerClientError) as exc:
            transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert exc.value.status == 503


def test_timeout_maps_to_indexer_client_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(TimeoutException("timeout"))
    with IndexerTransport("http://idx") as transport:
        with pytest.raises(IndexerClientError) as exc:
            transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert exc.value.status is None
    assert isinstance(exc.value.__cause__, TimeoutException)


def test_network_error_maps_to_indexer_client_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(NetworkError("dns"))
    with IndexerTransport("http://idx") as transport:
        with pytest.raises(IndexerClientError) as exc:
            transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert exc.value.status is None
    assert isinstance(exc.value.__cause__, NetworkError)


def test_user_supplied_client_is_not_closed() -> None:
    client = Client(base_url="http://idx")
    transport = IndexerTransport("http://idx", http_client=client)
    transport.close()
    assert not client.is_closed
    client.close()


def test_owned_client_is_closed_by_aclose() -> None:
    transport = IndexerTransport("http://idx")
    client = transport._client  # pyright: ignore[reportPrivateUsage]  # internal access
    transport.close()
    assert client.is_closed


def test_user_supplied_client_without_base_url_uses_transport_url(
    httpx_mock: HTTPXMock,
) -> None:
    httpx_mock.add_response(
        url="http://idx/subpath/network",
        json={"network": "localnet", "network_byte": 0x10, "epoch": 5},
    )
    with Client() as raw_client:
        with OotleClient.connect("http://idx/subpath/", http_client=raw_client) as client:
            assert client.network.value == 0x10


def test_user_supplied_client_with_other_base_url_routes_to_transport_url(
    httpx_mock: HTTPXMock,
) -> None:
    httpx_mock.add_response(url="http://idx/foo", json={"ok": True})
    with Client(base_url="http://other-host") as raw_client:
        with IndexerTransport("http://idx", http_client=raw_client) as transport:
            resp = transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert resp is not None
    assert resp.json() == {"ok": True}


@pytest.mark.parametrize(
    "exc_instance",
    [
        RemoteProtocolError("truncated chunked stream"),
        DecodingError("corrupt gzip payload"),
        InvalidURL("bad url"),
    ],
)
def test_protocol_decoding_and_url_errors_map_to_indexer_client_error(
    httpx_mock: HTTPXMock, exc_instance: Exception
) -> None:
    httpx_mock.add_exception(exc_instance)
    with IndexerTransport("http://idx") as transport:
        with pytest.raises(IndexerClientError) as exc:
            transport._request("GET", "foo")  # pyright: ignore[reportPrivateUsage]  # internal access
    assert exc.value.status is None
    assert exc.value.url == "http://idx/foo"
    assert exc.value.__cause__ is exc_instance
