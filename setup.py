from __future__ import annotations

import os

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext


class RequiredBuildExt(build_ext):
    """Build the native extension; fail installation if libsecp256k1 is unavailable."""

    def run(self):
        super().run()

    def build_extension(self, ext):
        super().build_extension(ext)


include_dirs = [
    "/opt/homebrew/include",
    "/usr/local/include",
]
library_dirs = [
    "/opt/homebrew/lib",
    "/usr/local/lib",
]

if os.environ.get("SECP256K1_INCLUDE_DIR"):
    include_dirs.insert(0, os.environ["SECP256K1_INCLUDE_DIR"])
if os.environ.get("SECP256K1_LIBRARY_DIR"):
    library_dirs.insert(0, os.environ["SECP256K1_LIBRARY_DIR"])

extra_compile_args = ["/O2"] if os.name == "nt" else ["-O3"]

setup(
    ext_modules=[
        Extension(
            "fast_clob_tools._fast_poly_c",
            sources=["src/fast_clob_tools/_fast_poly_c.c"],
            include_dirs=include_dirs,
            library_dirs=library_dirs,
            libraries=["secp256k1"],
            extra_compile_args=extra_compile_args,
        )
    ],
    cmdclass={"build_ext": RequiredBuildExt},
)
