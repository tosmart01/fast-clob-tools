from fast_clob_tools import (
    FastOrderBuilder,
    __version__,
    install_patch,
    is_native_available,
    is_prewarm_enabled,
    uninstall_patch,
)
from py_clob_client_v2.client import ClobClient
from py_clob_client_v2.clob_types import CreateOrderOptions, OrderArgs
from py_clob_client_v2.order_builder.constants import BUY
from py_clob_client_v2.signer import Signer


FAKE_PRIVATE_KEY = "0x" + "1" * 64


def test_version_is_declared():
    assert __version__ == "0.1.0"


def test_native_builder_signs_v2_limit_order():
    assert is_native_available()

    builder = FastOrderBuilder(signer=Signer(FAKE_PRIVATE_KEY, 137))
    order = builder.build_order(
        OrderArgs(token_id="1", price=0.51, size=5.0, side=BUY),
        CreateOrderOptions(tick_size="0.01", neg_risk=False),
    )

    assert order.signature.startswith("0x")
    assert len(order.signature) == 132


def test_install_patch_prewarm_argument_controls_builder_prewarm():
    install_patch(prewarm=False)
    assert not is_prewarm_enabled()

    install_patch(prewarm=True)
    assert is_prewarm_enabled()

    uninstall_patch()


def test_install_patch_affects_new_clients():
    install_patch(prewarm=False)

    client = ClobClient(
        "https://clob.polymarket.com",
        137,
        key=FAKE_PRIVATE_KEY,
    )

    assert isinstance(client.builder, FastOrderBuilder)
    uninstall_patch()
