# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2026 SUSE

import builtins
import logging
import sys
from pathlib import Path

import pytest

from klpbuild.klplib import symbol_checker
from klpbuild.klplib.symbol_checker import (ElfSymbolChecker, KlpDataSymbolChecker,
                                            SymbolCheckError, get_symbol_checker,
                                            klp_data_dir, klp_data_in_use, klp_data_uncovered,
                                            require_covered, warn_uncovered)


class FakeSymtab:
    def __init__(self, symbols):
        self.symbols = symbols

    def get_symbol_by_name(self, name):
        return self.symbols.get(name)


class FakeElf:
    def __init__(self, symbols):
        self.symtab = FakeSymtab(symbols)

    def get_section_by_name(self, name):
        return self.symtab


class FakeCS:
    kernel = "5.14.21-150400.24.1"
    archs = ["x86_64"]

    def full_cs_name(self):
        return "15.4u0"

    def find_obj_path(self, arch, mod):
        return f"{mod}.ko"


# Symbol table entries, like the pyelftools ones: st_shndx is the index of the
# section defining the symbol, or SHN_UNDEF for a reference to a symbol
# defined somewhere else.
DEFINED = {"st_shndx": 1, "st_value": 0}
UNDEFINED = {"st_shndx": "SHN_UNDEF", "st_value": 0}


def test_elf_missing_symbols(monkeypatch, caplog):
    elf = FakeElf({"present": [DEFINED], "dup": [DEFINED, DEFINED]})
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))
    monkeypatch.setattr(symbol_checker, "get_elf_object", lambda obj: elf)

    with caplog.at_level(logging.WARNING):
        missing = ElfSymbolChecker(FakeCS()).missing_symbols("x86_64", "vmlinux",
                                                              ["present", "dup", "absent"])

    assert missing == ["absent"]
    assert "symbol dup duplicated" in caplog.text
    assert "symbol present duplicated" not in caplog.text


def test_elf_undefined_symbol_is_missing(monkeypatch, caplog):
    # Only a reference to the symbol: the object doesn't define it
    elf = FakeElf({"referenced": [UNDEFINED], "both": [DEFINED, UNDEFINED]})
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))
    monkeypatch.setattr(symbol_checker, "get_elf_object", lambda obj: elf)

    with caplog.at_level(logging.WARNING):
        missing = ElfSymbolChecker(FakeCS()).missing_symbols("x86_64", "fs/ext4/ext4",
                                                              ["referenced", "both"])

    assert missing == ["referenced"]
    # A definition plus a reference is a single definition, not a duplicate
    assert "duplicated" not in caplog.text


def test_elf_module_unsupported(monkeypatch):
    seen = []

    def fake_check(arch, mod_path):
        seen.append((arch, mod_path))
        return mod_path == "unsupported.ko"

    monkeypatch.setattr(symbol_checker, "check_module_unsupported", fake_check)
    checker = ElfSymbolChecker(FakeCS())

    assert not checker.module_unsupported("x86_64", "ext4")
    assert checker.module_unsupported("x86_64", "unsupported")
    assert seen == [("x86_64", "ext4.ko"), ("x86_64", "unsupported.ko")]


def test_elf_missing_in_vmlinux(monkeypatch):
    paths = []

    def fake_symbols(path, defined):
        paths.append(path)
        assert defined
        return {"printk", "kmalloc"}

    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))
    monkeypatch.setattr(symbol_checker, "get_all_symbols_from_object", fake_symbols)

    missing = ElfSymbolChecker(FakeCS()).missing_in_vmlinux("x86_64", ["printk", "nope", "kmalloc"])

    assert missing == ["nope"]
    assert paths == [Path("/data/vmlinux.ko")]


@pytest.mark.usefixtures("klp_data")
def test_klp_data_missing_symbols(caplog):
    checker = get_symbol_checker(FakeCS())

    with caplog.at_level(logging.WARNING):
        missing = checker.missing_symbols("x86_64", "vmlinux", ["present", "dup", "absent"])

    assert missing == ["absent"]
    assert "symbol dup duplicated" in caplog.text


@pytest.mark.usefixtures("klp_data")
def test_klp_data_module_unsupported():
    checker = get_symbol_checker(FakeCS())

    assert not checker.module_unsupported("x86_64", "fs/ext4/ext4")
    assert checker.module_unsupported("x86_64", "drivers/foo/unsupported")


def test_klp_data_unknown_target(klp_data):
    klp_data.targets = ()

    with pytest.raises(SymbolCheckError, match="Run 'klp-data pull' or 'klp-data sync 15.4u0'"):
        get_symbol_checker(FakeCS()).missing_symbols("x86_64", "vmlinux", ["present"])


@pytest.mark.usefixtures("klp_data")
def test_klp_data_patchable_check_not_done(caplog):
    with caplog.at_level(logging.WARNING):
        get_symbol_checker(FakeCS()).missing_symbols("x86_64", "vmlinux", ["present"], True)

    assert "check if the symbols can be livepatched" in caplog.text


@pytest.mark.usefixtures("klp_data")
def test_klp_data_patchable_check_warns_once(caplog):
    with caplog.at_level(logging.WARNING):
        for arch in ("x86_64", "ppc64le"):
            for mod in ("vmlinux", "fs/ext4/ext4"):
                get_symbol_checker(FakeCS()).missing_symbols(arch, mod, ["present"], True)

    assert caplog.text.count("check if the symbols can be livepatched") == 1


@pytest.mark.usefixtures("klp_data")
def test_klp_data_module_name_with_dashes():
    # The module file is nvme-core.ko, symbols.db knows it as nvme_core
    checker = get_symbol_checker(FakeCS())

    assert checker.missing_symbols("x86_64", "drivers/nvme/host/nvme-core", ["present"]) == []
    assert not checker.module_unsupported("x86_64", "drivers/nvme/host/nvme-core")


@pytest.mark.usefixtures("klp_data")
def test_klp_data_module_named_all():
    with pytest.raises(SymbolCheckError, match="'all'"):
        get_symbol_checker(FakeCS()).missing_symbols("x86_64", "drivers/foo/all", ["present"])


@pytest.mark.usefixtures("klp_data")
def test_get_symbol_checker_prefers_klp_data():
    assert isinstance(get_symbol_checker(FakeCS()), KlpDataSymbolChecker)


@pytest.mark.usefixtures("klp_data")
@pytest.mark.parametrize("no_klp_data, backend", [("", "KlpDataSymbolChecker"),
                                                    ("1", "ElfSymbolChecker")])
def test_get_symbol_checker_logs_backend_once(monkeypatch, caplog, no_klp_data, backend):
    monkeypatch.setenv("KLPBUILD_NO_KLP_DATA", no_klp_data)

    with caplog.at_level(logging.INFO):
        for _ in range(3):
            get_symbol_checker(FakeCS())

    logged = [r for r in caplog.records if backend in r.getMessage()]
    assert len(logged) == 1
    assert logged[0].levelno == logging.INFO


@pytest.mark.usefixtures("klp_data")
def test_get_symbol_checker_can_be_forced_to_elf(monkeypatch):
    monkeypatch.setenv("KLPBUILD_NO_KLP_DATA", "1")

    assert isinstance(get_symbol_checker(FakeCS()), ElfSymbolChecker)


def test_get_symbol_checker_looks_for_symbols_db_in_data_dir(klp_data, monkeypatch):
    klp_data.needs_data_dir = True
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch="": Path("/data"))

    assert isinstance(get_symbol_checker(FakeCS()), KlpDataSymbolChecker)
    assert klp_data.data_dir == "/data"


def test_get_symbol_checker_warns_when_klp_data_dir_has_no_symbols_db(klp_data, monkeypatch, caplog):
    klp_data.needs_data_dir = True
    monkeypatch.setenv("KLP_DATA_DIR", "/user/dir")
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))

    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            get_symbol_checker(FakeCS())

    assert caplog.text.count("symbols.db not found in KLP_DATA_DIR (/user/dir), "
                             "using the one in /data instead") == 1


def test_get_symbol_checker_no_warning_without_klp_data_dir(klp_data, monkeypatch, caplog):
    klp_data.needs_data_dir = True
    monkeypatch.delenv("KLP_DATA_DIR", raising=False)
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))

    with caplog.at_level(logging.WARNING):
        get_symbol_checker(FakeCS())

    assert caplog.text == ""


@pytest.mark.usefixtures("klp_data")
@pytest.mark.parametrize("value, forced", [("1", True), ("yes", True), ("0", False), ("false", False),
                                           ("No", False), ("", False)])
def test_get_symbol_checker_no_klp_data_value(monkeypatch, value, forced):
    monkeypatch.setenv("KLPBUILD_NO_KLP_DATA", value)

    expected = ElfSymbolChecker if forced else KlpDataSymbolChecker
    assert isinstance(get_symbol_checker(FakeCS()), expected)


def test_get_symbol_checker_without_bindings(monkeypatch):
    monkeypatch.delenv("KLPBUILD_NO_KLP_DATA")
    # None in sys.modules makes the import fail with ImportError
    monkeypatch.setitem(sys.modules, "klp_data", None)

    assert isinstance(get_symbol_checker(FakeCS()), ElfSymbolChecker)


def test_get_symbol_checker_bindings_fail_to_load(monkeypatch, caplog):
    monkeypatch.delenv("KLPBUILD_NO_KLP_DATA")
    monkeypatch.delitem(sys.modules, "klp_data", raising=False)
    real_import = builtins.__import__

    def fail_import(name, *args, **kwargs):
        if name == "klp_data":
            raise OSError("libklp_data.so: cannot open shared object file")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_import)

    with caplog.at_level(logging.WARNING):
        assert isinstance(get_symbol_checker(FakeCS()), ElfSymbolChecker)

    assert "klp_data failed to load" in caplog.text


def test_get_symbol_checker_without_symbols_db(klp_data, monkeypatch, caplog):
    # Not in KLP_DATA_DIR and not in the data dir of klp-build either
    def not_found(data_dir=None):
        raise FileNotFoundError("symbols.db")

    monkeypatch.setattr(klp_data, "KlpData", not_found)
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch="": Path("/data"))

    with caplog.at_level(logging.WARNING):
        assert isinstance(get_symbol_checker(FakeCS()), ElfSymbolChecker)

    assert "Run 'klp-data pull' or 'klp-data sync' to populate it" in caplog.text


def test_get_symbol_checker_symbols_db_rejected(klp_data, monkeypatch, caplog):
    def rejected(data_dir=None):
        raise RuntimeError("unsupported schema version")

    monkeypatch.setattr(klp_data, "KlpData", rejected)

    with caplog.at_level(logging.WARNING):
        assert isinstance(get_symbol_checker(FakeCS()), ElfSymbolChecker)

    assert "klp_data failed to initialize (unsupported schema version)" in caplog.text


def test_klp_data_uncovered(klp_data):
    assert klp_data_uncovered([FakeCS()]) == []

    klp_data.targets = ()
    cs = FakeCS()
    assert klp_data_uncovered([cs]) == [cs]

    with pytest.raises(SymbolCheckError, match="Run 'klp-data pull' or 'klp-data sync'"):
        require_covered([cs])


def test_klp_data_uncovered_elf_backend():
    # klp_data is not in use: nothing to report
    assert klp_data_uncovered([FakeCS()]) is None
    require_covered([FakeCS()])


def test_require_covered_target_without_vmlinux(klp_data):
    # klp-data stores vmlinux with the codestream and arch: symbols.db is broken
    klp_data.missing_modules = {"vmlinux"}

    with pytest.raises(SymbolCheckError, match="vmlinux is missing"):
        require_covered([FakeCS()])


@pytest.mark.usefixtures("klp_data")
def test_klp_data_in_use():
    assert klp_data_in_use()


def test_klp_data_in_use_elf_backend():
    assert not klp_data_in_use()


def test_warn_uncovered_klp_data(klp_data, caplog):
    with caplog.at_level(logging.WARNING):
        warn_uncovered([FakeCS()])
    assert caplog.text == ""

    klp_data.targets = ()
    with caplog.at_level(logging.WARNING):
        warn_uncovered([FakeCS()])
    assert "15.4u0: not found in klp_data symbols.db" in caplog.text
    assert "Run 'klp-data pull' or 'klp-data sync'" in caplog.text


def test_warn_uncovered_elf_backend(caplog):
    # The ELF checks need the kernel binaries: ask for them, unless they are
    # being downloaded
    with caplog.at_level(logging.WARNING):
        warn_uncovered([FakeCS()], also_binaries=True)
    assert caplog.text == ""

    with caplog.at_level(logging.WARNING):
        warn_uncovered([FakeCS()])
    assert "--also-binaries" in caplog.text


def test_klp_data_dir_when_found_in_data_dir(klp_data, monkeypatch):
    klp_data.needs_data_dir = True
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))

    assert klp_data_dir() == "/data"


@pytest.mark.usefixtures("klp_data")
def test_klp_data_dir_when_found_through_klp_data_dir():
    assert klp_data_dir() is None


def test_klp_data_dir_elf_backend():
    assert klp_data_dir() is None
