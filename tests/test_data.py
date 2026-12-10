# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2026 SUSE

import logging
from types import SimpleNamespace

from klpbuild.klplib import data
from klpbuild.klplib.affected_file import AffectedModule
from klpbuild.plugins import data as data_plugin


def test_cs_is_missing_data(tmp_path):
    obj_dir = tmp_path / "obj"
    cs = SimpleNamespace(archs=["x86_64"], get_obj_dir=lambda arch: obj_dir)

    # Neither of the devel packages' files is there
    assert data.__cs_is_missing_data(cs, False)

    obj_dir.mkdir()
    (obj_dir / "Module.symvers").touch()

    def find_obj_path(arch, mod):
        assert mod == AffectedModule.VMLINUX
        raise FileNotFoundError(mod)

    cs.find_obj_path = find_obj_path

    # The devel packages are enough if the kernel binaries are not wanted
    assert not data.__cs_is_missing_data(cs, False)
    assert data.__cs_is_missing_data(cs, True)


def test_data_download_asks_for_binaries_with_elf(monkeypatch, caplog):
    # The ELF backend is in use (see conftest)

    monkeypatch.setattr(data_plugin, "get_supported_codestreams", lambda: ["15.4u0"])
    monkeypatch.setattr(data_plugin, "filter_codestreams", lambda lp_filter, cs: cs)
    monkeypatch.setattr(data_plugin, "download_missing_cs_data", lambda cs, also_binaries: None)

    args = {"download": True, "force": False, "cleanup_obsolete": False, "update": False,
            "verify_all": False, "lp_filter": None}
    with caplog.at_level(logging.WARNING):
        data_plugin.run(**args)
    assert "pass --also-binaries" in caplog.text

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        data_plugin.run(**args, also_binaries=True)
    assert caplog.text == ""


def test_scan_download_doesnt_ask_for_binaries(tmp_path, caplog):
    # scan downloads through download_missing_cs_data, and never reads the
    # kernel binaries
    (tmp_path / "Module.symvers").touch()
    cs = SimpleNamespace(archs=["x86_64"], get_obj_dir=lambda arch: tmp_path,
                         full_cs_name=lambda: "15.4u0")

    with caplog.at_level(logging.WARNING):
        data.download_missing_cs_data([cs])
    assert caplog.text == ""
