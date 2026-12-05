"""Decoders for the CBOR values the indexer serves, via ``ootle-wasm-bor``.

Since tari-ootle 0.48 the indexer serves engine values (substate values,
execution results, receipts, events) as base64 of their CBOR encoding. The
vendored ``ootle-wasm-bor`` blob decodes one into the JSON the indexer used
to serve, so the existing JSON parsers keep working on the result.
"""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any

import wasmtime

from ootle.errors import CryptoBridgeError, InvalidArgumentError

from ._bridge import _abi, load_bor_bridge
from ._wasm_results import take_str_result


class EncodedKind(StrEnum):
    """The type a base64 CBOR value encodes, named by its decoder export."""

    SUBSTATE_VALUE = "decodeSubstateValue"
    EXECUTE_RESULT = "decodeExecuteResult"
    TRANSACTION_RECEIPT = "decodeTransactionReceipt"
    EVENT = "decodeEvent"


def _validate_decode_args(kind: object, encoded: object) -> tuple[str, str]:
    if not isinstance(kind, EncodedKind):
        msg = f"kind must be an EncodedKind member, got {kind!r}"
        raise InvalidArgumentError(msg)
    if not isinstance(encoded, str):
        msg = f"encoded must be a str, got {type(encoded).__name__}"
        raise TypeError(msg)
    return str(kind), encoded


def decode(kind: EncodedKind, encoded: str) -> Any:
    """Decode base64 CBOR *encoded* as a *kind* and return its parsed JSON.

    Raises:
        InvalidArgumentError: *kind* is not an :class:`EncodedKind` member.
        TypeError: *encoded* is not a ``str``.
        CryptoBridgeError: *encoded* is not base64, its bytes are not a
            complete encoding of a *kind*, or the WASM decoder trapped.
    """
    export_name, encoded_str = _validate_decode_args(kind, encoded)
    bridge = load_bor_bridge()
    with bridge.lock:
        try:
            export_fn = bridge.exports[export_name]
        except KeyError as exc:
            msg = f"WASM BOR module is missing export {export_name!r}"
            raise CryptoBridgeError(msg, context=export_name) from exc
        ptr, length = _abi.alloc_str(bridge, encoded_str)
        try:
            ret = export_fn(bridge.store, ptr, length)
            text = take_str_result(bridge, ret, context=export_name)
        except (wasmtime.WasmtimeError, wasmtime.Trap) as exc:
            panic = bridge.consume_panic()
            detail = f"{panic} ({exc})" if panic else str(exc)
            raise CryptoBridgeError(detail, context=export_name) from exc
    return json.loads(text)


__all__ = ["EncodedKind", "decode"]
