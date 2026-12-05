"""``AsyncOotleClient`` — async Tari L2 indexer client."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Self, override

from ootle.errors import InvalidArgumentError

from ._balances import get_account_balance, get_account_balances
from ._client_builders import make_account, make_component, make_faucet
from ._client_reads import (
    fetch_substates_for_client,
    get_epoch_for_client,
    get_network_for_client,
    get_substate_for_client,
    watch_events_for_client,
)
from ._client_stealth_reads import ClientStealthReadsMixin
from ._client_writes import ClientWritesMixin
from ._resolver import AsyncTransactionInputResolver
from ._transport import AsyncIndexerTransport

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Sequence

    import httpx

    from ootle._async.builders import IAsyncAccount, IAsyncComponent, IAsyncFaucet
    from ootle._crypto import CryptoProvider
    from ootle._types.address import ComponentAddress, ResourceAddress
    from ootle._types.amount import Amount
    from ootle._types.events import TransactionEvent, TransactionEventFilter
    from ootle._types.network import Network
    from ootle._types.substate import Substate, SubstateId
    from ootle.wallet import OotleWallet


def _validate_timeout(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        msg = f"transaction_timeout must be a finite positive number, got {type(value).__name__}"
        raise InvalidArgumentError(msg)
    timeout = float(value)
    if not math.isfinite(timeout) or timeout <= 0.0:
        msg = f"transaction_timeout must be finite and > 0, got {value!r}"
        raise InvalidArgumentError(msg)
    return timeout


class AsyncOotleClient(ClientWritesMixin, ClientStealthReadsMixin):
    """Async client for the Tari L2 indexer."""

    __slots__ = (
        "_crypto",
        "_network",
        "_resolver",
        "_transport",
        "transaction_timeout",
        "wallet",
    )

    def __init__(
        self,
        transport: AsyncIndexerTransport,
        wallet: OotleWallet | None = None,
        *,
        transaction_timeout: float = 60.0,
        crypto: CryptoProvider | None = None,
    ) -> None:
        self.transaction_timeout = _validate_timeout(transaction_timeout)
        self._transport = transport
        self._network: Network | None = None
        self.wallet = wallet
        # None defers WASM bridge instantiation until first write/stealth use.
        self._crypto = crypto
        self._resolver = AsyncTransactionInputResolver(transport)

    @override
    def __setattr__(self, name: str, value: object) -> None:
        if name == "transaction_timeout":
            value = _validate_timeout(value)
        object.__setattr__(self, name, value)

    @classmethod
    def connect(
        cls,
        url: str,
        *,
        wallet: OotleWallet | None = None,
        http_client: httpx.AsyncClient | None = None,
        transaction_timeout: float = 60.0,
        crypto: CryptoProvider | None = None,
    ) -> Self:
        """Build an unwarmed client. Use as ``async with`` to connect."""
        validated = _validate_timeout(transaction_timeout)
        return cls(
            AsyncIndexerTransport(url, http_client=http_client),
            wallet,
            transaction_timeout=validated,
            crypto=crypto,
        )

    async def open(self) -> Self:
        """Warm the cached network — idempotent."""
        info = await self._transport.get_network_info()
        self._network = info.network
        return self

    async def aclose(self) -> None:
        """Close the underlying transport."""
        await self._transport.aclose()

    async def __aenter__(self) -> Self:
        try:
            await self.open()
        except BaseException:
            await self.aclose()
            raise
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    @property
    def network(self) -> Network:
        """The network captured at :meth:`open`-time. Raises ``RuntimeError`` if unopened."""
        if self._network is None:
            # Keep literal out of f-string so unasync rewrites `await open()`.
            hint = "call `await open()` first."
            msg = f"{type(self).__name__} has not been opened — {hint}"
            raise RuntimeError(msg)
        return self._network

    @property
    def resolver(self) -> AsyncTransactionInputResolver:
        """The resolver used by template builders to satisfy want-inputs."""
        return self._resolver

    async def get_network(self) -> Network:
        """Round-trip ``GET network`` and return the current network."""
        return await get_network_for_client(self._transport)

    async def get_epoch(self) -> int:
        """Round-trip ``GET network`` and return the current epoch."""
        return await get_epoch_for_client(self._transport)

    async def fetch_substate(self, id: SubstateId) -> Substate | None:
        """Return the substate or ``None`` on 404."""
        return await self._transport.fetch_substate(id)

    async def get_substate(self, id: SubstateId) -> Substate:
        """Return the substate; raise :class:`IndexerClientError` on 404."""
        return await get_substate_for_client(self._transport, id)

    async def fetch_substates(self, ids: Sequence[SubstateId]) -> dict[SubstateId, Substate]:
        """Batched substate fetch; chunked at 20 per HTTP call."""
        return await fetch_substates_for_client(self._transport, ids)

    async def get_account_balance(
        self, account: ComponentAddress, resource: ResourceAddress
    ) -> Amount:
        """Return the balance of ``resource`` held by ``account``."""
        return await get_account_balance(self._transport, account, resource)

    async def get_account_balances(
        self, account: ComponentAddress
    ) -> dict[ResourceAddress, Amount]:
        """Return all ``{resource: balance}`` pairs held by ``account``."""
        return await get_account_balances(self._transport, account)

    def account(self) -> IAsyncAccount:
        """Build a new account transaction (sugar for ``IAsyncAccount(self)``)."""
        return make_account(self)

    def faucet(self) -> IAsyncFaucet:
        """Build a new public-faucet transaction (sugar for ``IAsyncFaucet(self)``)."""
        return make_faucet(self)

    def component(self) -> IAsyncComponent:
        """Build a new component transaction (sugar for ``IAsyncComponent(self)``)."""
        return make_component(self)

    def watch_events(
        self, filter: TransactionEventFilter | None = None
    ) -> AsyncIterator[TransactionEvent]:
        """Stream matching template events from the indexer SSE channel."""
        return watch_events_for_client(self._transport, filter)
