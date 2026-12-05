"""Regression tests for network URLs, SSE finalized parsing, outcomes, and substate merges."""

from __future__ import annotations

import json

import pytest

from ootle._types._sse_events import parse_finalized_event
from ootle._types.network import Network, NetworkInfo, default_indexer_url
from ootle._types.outcome import TransactionOutcome
from ootle._types.reject_reason import Abort
from ootle._types.substate import SubstateId, SubstateRequirement
from ootle.errors import InvalidArgumentError


def test_default_indexer_url_supports_esmeralda_and_validates_network_type() -> None:
    url = default_indexer_url(Network.ESMERALDA)
    assert url == "https://esme-indexer-a.ootle.tari.com"

    for bad in ("localnet", 0x10, None):
        with pytest.raises(InvalidArgumentError, match="Network"):
            default_indexer_url(bad)  # pyright: ignore[reportArgumentType]


def test_network_info_validates_network_and_epoch() -> None:
    info = NetworkInfo(network=Network.ESMERALDA, epoch=0)
    assert info.epoch == 0

    with pytest.raises(InvalidArgumentError, match="network"):
        NetworkInfo(network="esmeralda", epoch=1)  # pyright: ignore[reportArgumentType]
    with pytest.raises(InvalidArgumentError, match="epoch"):
        NetworkInfo(network=Network.LOCAL_NET, epoch=-1)
    with pytest.raises(InvalidArgumentError, match="epoch"):
        NetworkInfo(network=Network.LOCAL_NET, epoch=True)


def test_parse_finalized_event_rejects_non_str_blank_tx_id_and_blank_outcome() -> None:
    assert parse_finalized_event(None) is None  # pyright: ignore[reportArgumentType]
    assert parse_finalized_event(123) is None  # pyright: ignore[reportArgumentType]
    assert parse_finalized_event(json.dumps({"transaction_id": "", "outcome": "Commit"})) is None
    assert parse_finalized_event(json.dumps({"transaction_id": "   ", "outcome": "Commit"})) is None

    assert parse_finalized_event(json.dumps({"transaction_id": "tx1", "outcome": ""})) == (
        "tx1",
        None,
    )
    assert parse_finalized_event(
        json.dumps({"transaction_id": "tx1", "outcome": {"  ": None}})
    ) == (
        "tx1",
        None,
    )


def test_transaction_outcome_enforces_kind_and_reason_invariants() -> None:
    with pytest.raises(InvalidArgumentError, match="commit"):
        TransactionOutcome(kind="commit", reason="unexpected")
    with pytest.raises(InvalidArgumentError, match="commit"):
        TransactionOutcome(
            kind="commit",
            reason=None,
            reject_reason=Abort(reason="ExecutionFailure"),
        )
    with pytest.raises(InvalidArgumentError, match="reason"):
        TransactionOutcome(kind="reject", reason=None)
    with pytest.raises(InvalidArgumentError, match="reason"):
        TransactionOutcome(kind="only_fee_commit", reason=None)
    with pytest.raises(InvalidArgumentError, match="kind"):
        TransactionOutcome(kind="pending", reason="x")  # pyright: ignore[reportArgumentType]


def test_substate_requirement_merge_rejects_mismatched_id_and_conflicting_versions() -> None:
    a = SubstateRequirement(id=SubstateId("component_a"), version=2, is_write=False)
    b_diff_id = SubstateRequirement(id=SubstateId("component_b"), version=None, is_write=True)
    with pytest.raises(InvalidArgumentError, match="different substates"):
        a.merge(b_diff_id)

    b_conflict = SubstateRequirement(id=SubstateId("component_a"), version=5, is_write=True)
    with pytest.raises(InvalidArgumentError, match="conflicting versions"):
        a.merge(b_conflict)

    same_ver = a.merge(SubstateRequirement(id=SubstateId("component_a"), version=2, is_write=True))
    assert same_ver == SubstateRequirement(id=SubstateId("component_a"), version=2, is_write=True)
