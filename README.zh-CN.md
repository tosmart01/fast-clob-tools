# fast-clob-tools

[English README](./README.md)

`fast-clob-tools` 提供面向 `py-clob-client-v2` 的可选原生加速工具。当前版本
会替换官方 `OrderBuilder`，让后续创建的 client 使用 C 扩展和
`libsecp256k1` 来完成 Polymarket V2 限价单构造和签名。

当前版本：`0.1.0`。

## 基准样例

测试环境：macOS arm64、Python 3.11、Homebrew 安装的 `libsecp256k1`。
单位是微秒（`us`）。

完整 V2 build+sign 路径对比：

| 签名类型 | 场景 | Python C 扩展 | Rust SDK | 对比 |
| --- | --- | --- | --- | --- |
| `1` | 首次，无 prewarm | ~86-91 us | ~132 us | Python ↓ ~31-35% |
| `1` | 首次，`prewarm=True` | ~24 us | ~132 us | Python ↓ ~82% |
| `1` | hot p50 | ~33 us | ~57.5 us | Python ↓ ~43% |
| `1` | idle 1 秒后 | ~128 us，随后 ~51 us | ~352 us | Python ↓ |
| `3` / Poly1271 | 首次，无 prewarm | ~22 us | ~162 us | Python ↓ ~86% |
| `3` / Poly1271 | hot p50 | ~15.7 us | ~54.5 us | Python ↓ ~71% |
| `3` / Poly1271 | idle 1 秒后 | ~195 us，~124 us，随后 ~64 us | ~342 us | Python ↓ |

`signatureType=3` / Poly1271 会生成 636 字符的 signature hex 字符串。

结论说明：

- `prewarm=True` 会把 signer 预热成本放到 builder 创建阶段，从而降低第一笔真实订单延迟。
- hot loop 下，当前 C 扩展比 Rust SDK full build+sign 更快，因为它是更窄的 V2 限价单 fast path。
- Rust raw/prebuilt sign 数据和这里不等价；它不包含 Python 风格金额换算、timestamp/salt、V2 order 构造和完整 signed-order 输出。

基准脚本形态：

```python
import statistics
import time

from fast_clob_tools import FastOrderBuilder, install_patch, is_native_available

install_patch(prewarm=False)

from py_clob_client_v2.clob_types import CreateOrderOptions, OrderArgs
from py_clob_client_v2.order_builder import OrderBuilder
from py_clob_client_v2.signer import Signer

assert is_native_available()

signer = Signer("0x" + "1" * 64, 137)
builder = OrderBuilder(signer=signer)
assert isinstance(builder, FastOrderBuilder)

order_args = OrderArgs(
    token_id="1",
    price=0.01,
    side="BUY",
    size=10,
    expiration=0,
)
options = CreateOrderOptions(tick_size="0.01", neg_risk=False)

def sign_us() -> float:
    start = time.perf_counter_ns()
    order = builder.build_order(order_args, options, version=2)
    assert order.signature
    return (time.perf_counter_ns() - start) / 1_000

first = sign_us()
samples = [sign_us() for _ in range(1_000)]
time.sleep(1)
after_idle = [sign_us() for _ in range(8)]

print(f"first={first:.3f}us")
print(f"hot_p50={statistics.median(samples):.3f}us")
print("after_idle=", ", ".join(f"{v:.3f}us" for v in after_idle))
```

说明：

- `prewarm=False` 用于测试没有 dummy native sign 的第一笔真实签名。
- `prewarm=True` 会在 `FastOrderBuilder` 创建时预热 native signer，第一笔真实订单延迟更低。
- `sleep/idle` 测试会包含操作系统调度、CPU/cache 冷路径影响。
- 具体数字和机器、Python 版本、负载有关；这些结果用于 sanity check，不是跨机器保证。

## 支持范围

已实现：

- Polymarket V2 限价单构造和签名。
- `signatureType` 0、1、2、3。
- `signatureType=3` 的 Poly1271 wrapped signature。
- 普通 V2 exchange 和 negative-risk V2 exchange。

未实现：

- V1 订单。
- 市价单。
- 下单提交或 Polymarket HTTP 调用。
- 静默回退到官方 Python 签名路径。

不支持的路径会直接抛出 `NotImplementedError` 或安装/运行错误。

## 环境要求

- Python 3.9.10 或更高。
- 当前平台可用的 C 编译工具链。
- 安装时可以找到 `libsecp256k1` 的开发头文件和库文件。

如果原生扩展无法编译，安装会直接失败。当前包不提供跨平台内置 wheel。

## 安装

### macOS

Apple Silicon / Homebrew：

```bash
brew install secp256k1
python -m pip install fast-clob-tools
```

如果 Homebrew 不在标准路径：

```bash
SECP256K1_INCLUDE_DIR=/opt/homebrew/include \
SECP256K1_LIBRARY_DIR=/opt/homebrew/lib \
python -m pip install fast-clob-tools
```

Intel Homebrew 通常使用 `/usr/local`：

```bash
SECP256K1_INCLUDE_DIR=/usr/local/include \
SECP256K1_LIBRARY_DIR=/usr/local/lib \
python -m pip install fast-clob-tools
```

安装本地源码：

```bash
python -m pip install .
```

### Linux

Debian / Ubuntu 的包名会随发行版版本变化。如果可用：

```bash
sudo apt-get update
sudo apt-get install -y build-essential python3-dev pkg-config libsecp256k1-dev
python -m pip install fast-clob-tools
```

如果发行版没有 `libsecp256k1-dev`，先自行编译安装：

```bash
git clone https://github.com/bitcoin-core/secp256k1.git
cd secp256k1
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
  -DSECP256K1_BUILD_TESTS=OFF \
  -DSECP256K1_BUILD_BENCHMARK=OFF \
  -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF
cmake --build build --parallel
sudo cmake --install build
```

然后安装：

```bash
SECP256K1_INCLUDE_DIR=/usr/local/include \
SECP256K1_LIBRARY_DIR=/usr/local/lib \
python -m pip install fast-clob-tools
```

安装本地源码：

```bash
python -m pip install .
```

### Windows

先安装 MSVC Build Tools，再用 vcpkg 安装 `secp256k1`：

```powershell
git clone https://github.com/microsoft/vcpkg C:\vcpkg
C:\vcpkg\bootstrap-vcpkg.bat
C:\vcpkg\vcpkg.exe install secp256k1:x64-windows-static-md
```

在可以使用 MSVC 的 Developer PowerShell 中执行：

```powershell
$env:SECP256K1_INCLUDE_DIR = "C:\vcpkg\installed\x64-windows-static-md\include"
$env:SECP256K1_LIBRARY_DIR = "C:\vcpkg\installed\x64-windows-static-md\lib"
python -m pip install fast-clob-tools
```

安装本地源码：

```powershell
python -m pip install .
```

## 验证

```bash
python - <<'PY'
from fast_clob_tools import __version__, is_native_available

assert is_native_available()
print(f"fast-clob-tools {__version__} native extension ok")
PY
```

## 使用方式

必须在创建或导入模块级 `py-clob-client-v2` client 之前 patch：

```python
from fast_clob_tools import install_patch

install_patch(prewarm=True)

from py_clob_client_v2.clob_types import CreateOrderOptions, OrderArgs
from py_clob_client_v2.order_builder import OrderBuilder
from py_clob_client_v2.signer import Signer

# install_patch() 之后创建的 builder 会使用 FastOrderBuilder。
builder = OrderBuilder(signer=Signer("0x" + "1" * 64, 137))
order = builder.build_order(
    OrderArgs(token_id="1", price=0.51, size=5.0, side="BUY"),
    CreateOrderOptions(tick_size="0.01", neg_risk=False),
    version=2,
)
```

`prewarm` 控制 `FastOrderBuilder` 创建时是否运行 dummy V2 限价单签名来预热 native signer：

```python
install_patch(prewarm=False)  # 严格测试 first sign
install_patch(prewarm=True)   # 降低第一笔真实订单延迟
```

## 最小本地示例

下面使用 fake private key 本地签一笔 V2 限价单，不会提交到 Polymarket。

```bash
python - <<'PY'
import time

from fast_clob_tools import install_patch, is_native_available
from py_clob_client_v2.clob_types import CreateOrderOptions, OrderArgs
from py_clob_client_v2.order_builder.constants import BUY
from py_clob_client_v2.signer import Signer

install_patch(prewarm=False)
assert is_native_available()

from py_clob_client_v2.order_builder import OrderBuilder

signer = Signer("0x" + "1" * 64, 137)
builder = OrderBuilder(signer=signer)

order_args = OrderArgs(token_id="1", price=0.51, size=5.0, side=BUY)
options = CreateOrderOptions(tick_size="0.01", neg_risk=False)

start = time.perf_counter_ns()
signed_order = builder.build_order(order_args, options, version=2)
elapsed_us = (time.perf_counter_ns() - start) / 1_000

print(f"signature={signed_order.signature[:18]}... chars={len(signed_order.signature)}")
print(f"elapsed_us={elapsed_us:.2f}")
PY
```

## 开发

创建本地环境并从当前源码安装：

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install . pytest build
pytest tests
```

构建源码包和 wheel：

```bash
python -m build
```

## License

本包使用仓库许可证发布。见 `../../LICENSE`。
