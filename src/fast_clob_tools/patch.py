from __future__ import annotations

import sys
from typing import Any

from py_clob_client_v2.config import get_contract_config
from py_clob_client_v2.constants import BYTES32_ZERO
from py_clob_client_v2.order_builder.builder import OrderBuilder as _OriginalOrderBuilder
from py_clob_client_v2.order_utils.model.order_data_v2 import SignedOrderV2

try:
    from ._fast_poly_c import FastPolySigner as _NativeFastPolySigner
except Exception:  # pragma: no cover - native extension is required at install time
    _NativeFastPolySigner = None


_PATCHED = False
_PREWARM_ENABLED = True


def is_native_available() -> bool:
    return _NativeFastPolySigner is not None


def is_prewarm_enabled() -> bool:
    return _PREWARM_ENABLED


def _signer_private_key(signer: Any) -> str:
    key = getattr(signer, "private_key", None)
    if not isinstance(key, str):
        raise RuntimeError("fast_clob_tools requires a signer with a string private_key")
    return key


class FastOrderBuilder(_OriginalOrderBuilder):
    """Low-latency V2 limit-order builder backed by the native extension."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if _NativeFastPolySigner is None:
            raise RuntimeError("fast_clob_tools native extension is unavailable")
        if self.signer is None:
            raise RuntimeError("fast_clob_tools requires an authenticated signer")

        contract_config = get_contract_config(self.signer.get_chain_id())
        maker = self.funder
        signer = self._v2_order_signer()
        private_key = _signer_private_key(self.signer)

        self._fast_poly_exchange_v2 = _NativeFastPolySigner(
            private_key=private_key,
            chain_id=self.signer.get_chain_id(),
            exchange=contract_config.exchange_v2,
            maker=maker,
            signer=signer,
            signature_type=int(self.signature_type),
        )
        self._fast_poly_neg_risk_exchange_v2 = _NativeFastPolySigner(
            private_key=private_key,
            chain_id=self.signer.get_chain_id(),
            exchange=contract_config.neg_risk_exchange_v2,
            maker=maker,
            signer=signer,
            signature_type=int(self.signature_type),
        )

        if is_prewarm_enabled():
            self._prewarm_fast_signers()

    def _prewarm_fast_signers(self) -> None:
        for fast in (self._fast_poly_exchange_v2, self._fast_poly_neg_risk_exchange_v2):
            fast.build_limit_order_v2(
                "1",
                0.01,
                1.0,
                "BUY",
                "0.01",
                BYTES32_ZERO,
                BYTES32_ZERO,
                0,
            )

    def _fast_signer(self, neg_risk: bool):
        return self._fast_poly_neg_risk_exchange_v2 if neg_risk else self._fast_poly_exchange_v2

    def build_order(self, order_args, options, version: int = 2, fee_rate_bps=None):
        if version != 2:
            raise NotImplementedError("fast_clob_tools only implements version=2 limit orders")

        (
            salt,
            token_id,
            maker_amount,
            taker_amount,
            side,
            signature_type,
            timestamp,
            metadata,
            builder,
            expiration,
            signature,
        ) = self._fast_signer(bool(options.neg_risk)).build_limit_order_v2(
            order_args.token_id,
            float(order_args.price),
            float(order_args.size),
            order_args.side,
            options.tick_size,
            getattr(order_args, "metadata", BYTES32_ZERO),
            getattr(order_args, "builder_code", BYTES32_ZERO),
            getattr(order_args, "expiration", 0),
        )

        return SignedOrderV2(
            salt=salt,
            maker=self.funder,
            signer=self._v2_order_signer(),
            tokenId=token_id,
            makerAmount=maker_amount,
            takerAmount=taker_amount,
            side=side,
            signatureType=signature_type,
            timestamp=timestamp,
            metadata=metadata,
            builder=builder,
            expiration=expiration,
            signature=signature,
        )

    def build_market_order(self, order_args, options, version: int = 2, fee_rate_bps=None):
        raise NotImplementedError("fast_clob_tools only implements version=2 limit orders")


def install_patch(*, prewarm: bool = True) -> type[FastOrderBuilder]:
    """Patch py-clob-client-v2 so future clients use the native V2 limit builder."""

    global _PATCHED, _PREWARM_ENABLED
    import py_clob_client_v2.order_builder as order_builder_pkg
    import py_clob_client_v2.order_builder.builder as order_builder_module

    _PREWARM_ENABLED = prewarm
    order_builder_module.OrderBuilder = FastOrderBuilder
    order_builder_pkg.OrderBuilder = FastOrderBuilder
    client_module = sys.modules.get("py_clob_client_v2.client")
    if client_module is not None:
        client_module.OrderBuilder = FastOrderBuilder
    _PATCHED = True
    return FastOrderBuilder


def uninstall_patch() -> type[_OriginalOrderBuilder]:
    """Restore the official OrderBuilder class."""

    global _PATCHED
    import py_clob_client_v2.order_builder as order_builder_pkg
    import py_clob_client_v2.order_builder.builder as order_builder_module

    order_builder_module.OrderBuilder = _OriginalOrderBuilder
    order_builder_pkg.OrderBuilder = _OriginalOrderBuilder
    client_module = sys.modules.get("py_clob_client_v2.client")
    if client_module is not None:
        client_module.OrderBuilder = _OriginalOrderBuilder
    _PATCHED = False
    return _OriginalOrderBuilder
