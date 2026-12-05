"""Regression tests for WASM runtime VERSION/instantiation, BOR decode, and crypto guards."""

from __future__ import annotations

import pytest
import wasmtime

from ootle._crypto import _bor, _wasm_runtime, ensure_stealth_capable
from ootle._crypto._bor import EncodedKind
from ootle._crypto._bridge import _abi
from ootle.errors import CryptoBridgeError, InvalidArgumentError

_REAL_BOR_DECODE = _bor.decode


@pytest.mark.parametrize(
    "bad_version",
    [
        # Wrong key order / unexpected keys
        f"sha256: {'ab' * 32}\nupstream: 0.57.0\nfetched: 2026-01-01\nsource: npm\n",
        f"other: 0.57.0\nsha256: {'ab' * 32}\nfetched: 2026-01-01\nsource: npm\n",
        # Empty field value
        f"upstream:   \nsha256: {'ab' * 32}\nfetched: 2026-01-01\nsource: npm\n",
        # Extra trailing metadata line
        f"upstream: 0.57.0\nsha256: {'ab' * 32}\nfetched: 2026-01-01\nsource: npm\nextra: 1\n",
        # Non-hex or uppercase or wrong-length sha256
        f"upstream: 0.57.0\nsha256: {'AB' * 32}\nfetched: 2026-01-01\nsource: npm\n",
        "upstream: 0.57.0\nsha256: deadbeef\nfetched: 2026-01-01\nsource: npm\n",
    ],
)
def test_parse_version_rejects_malformed_metadata(bad_version: str) -> None:
    with pytest.raises(CryptoBridgeError, match="VERSION"):
        _wasm_runtime._parse_version(bad_version)  # pyright: ignore[reportPrivateUsage]


def test_wasm_runtime_load_wraps_invalid_wasm_module_in_crypto_bridge_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    version = _wasm_runtime._Version(  # pyright: ignore[reportPrivateUsage]
        upstream="0.57.0",
        sha256="ab" * 32,
        fetched="2026-01-01",
        source="test",
    )
    monkeypatch.setattr(
        _wasm_runtime,
        "load_blob",
        lambda _spec=_wasm_runtime.CORE_BLOB: (b"\x00asm\x99\x99\x99\x99", version),
    )
    with pytest.raises(CryptoBridgeError) as exc_info:
        _wasm_runtime.WasmRuntime.load()
    assert exc_info.value.context == "instantiate"


def test_bor_decode_validates_kind_and_encoded_before_wasm_alloc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alloc_calls = 0
    real_alloc = _abi.alloc_str

    def counting_alloc(bridge: object, text: str) -> tuple[int, int]:
        nonlocal alloc_calls
        alloc_calls += 1
        return real_alloc(bridge, text)  # pyright: ignore[reportArgumentType]

    monkeypatch.setattr(_abi, "alloc_str", counting_alloc)

    with pytest.raises(InvalidArgumentError, match="EncodedKind"):
        _REAL_BOR_DECODE("notAnExport", "AA==")  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="encoded"):
        _REAL_BOR_DECODE(EncodedKind.SUBSTATE_VALUE, b"AA==")  # pyright: ignore[reportArgumentType]
    assert alloc_calls == 0


def test_bor_decode_wraps_wasmtime_trap_in_crypto_bridge_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _TrapBridge:
        lock = _bor.load_bor_bridge().lock
        store = _bor.load_bor_bridge().store

        @property
        def exports(self) -> dict[str, object]:
            def _boom(*_args: object) -> object:
                msg = "wasm unreachable"
                raise wasmtime.WasmtimeError(msg)

            return {str(EncodedKind.SUBSTATE_VALUE): _boom}

        def consume_panic(self) -> str | None:
            return "decoder panicked"

    def _zero_alloc(_bridge: object, _text: str) -> tuple[int, int]:
        return (0, 0)

    monkeypatch.setattr(_bor, "load_bor_bridge", _TrapBridge)
    monkeypatch.setattr(_abi, "alloc_str", _zero_alloc)

    with pytest.raises(CryptoBridgeError, match="decoder panicked") as exc_info:
        _bor.decode(EncodedKind.SUBSTATE_VALUE, "AA==")
    assert exc_info.value.context == str(EncodedKind.SUBSTATE_VALUE)


def _noop(*_args: object, **_kwargs: object) -> None:
    """Callable placeholder for stealth capability probe."""


def test_ensure_stealth_capable_rejects_non_callable_stealth_attributes() -> None:
    attrs: dict[str, object] = {
        "generate_outputs_statement": None,
        "generate_balance_proof_signature": _noop,
        "unblind_output": _noop,
        "aggregate_input_masks": _noop,
        "stealth_dh_secret": _noop,
        "validate_transfer": 123,
    }
    bad_provider = type("NonCallableStealth", (), attrs)()
    with pytest.raises(InvalidArgumentError, match="generate_outputs_statement") as exc_info:
        ensure_stealth_capable(bad_provider)
    assert "validate_transfer" in str(exc_info.value)
