# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2026 SUSE

import sys
import types

import pytest

from klpbuild.klplib import symbol_checker


@pytest.fixture(autouse=True)
def elf_symbol_checker(monkeypatch):
    """
    Parse the ELF objects by default, so that the tests don't depend on the
    klp_data bindings and symbols.db being installed. The tests of the
    klp_data backend enable it explicitly.
    """
    # pylint: disable=protected-access
    monkeypatch.setenv("KLPBUILD_NO_KLP_DATA", "1")
    symbol_checker._klp_data_source.cache_clear()
    yield
    symbol_checker._klp_data_source.cache_clear()


class FakeKlpData:
    """Stands for both the klp_data module and the KlpData instance."""

    # Mirrors the klp_data API, names and signatures included
    # pylint: disable=invalid-name,unused-argument

    class TargetNotFoundError(KeyError):
        pass

    class ModuleNotFoundError(KeyError):
        pass

    def __init__(self, targets=("15.4u0",)):
        self.targets = targets
        # Only found with an explicit data_dir, like with KLP_DATA_DIR unset
        self.needs_data_dir = False
        self.data_dir = None
        # Modules missing from the targets, like with a broken symbols.db
        self.missing_modules = set()

    def KlpData(self, data_dir=None):
        if self.needs_data_dir and data_dir is None:
            raise FileNotFoundError("symbols.db")
        self.data_dir = data_dir
        return self

    def check_module(self, module):
        # symbols.db stores the module names with underscores, like the kernel
        if module and "-" in module or module in self.missing_modules:
            raise self.ModuleNotFoundError(module)

    def get_sym(self, cs, arch, symbol, module=None, clones=False):
        if cs not in self.targets:
            raise self.TargetNotFoundError(cs)
        self.check_module(module)
        defs = {"present": 1, "dup": 2}.get(symbol, 0)
        return [types.SimpleNamespace(defined=True)] * defs

    def get_module(self, cs, arch, module):
        if cs not in self.targets:
            raise self.TargetNotFoundError(cs)
        self.check_module(module)
        return types.SimpleNamespace(supported=module != "unsupported")


@pytest.fixture
def klp_data(monkeypatch):
    fake = FakeKlpData()
    monkeypatch.delenv("KLPBUILD_NO_KLP_DATA")
    monkeypatch.setitem(sys.modules, "klp_data", fake)
    return fake
