# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2025 SUSE
# Author: Marcos Paulo de Souza <mpdesouza@suse.com>

import inspect
from types import SimpleNamespace
from pathlib import Path

from lxml import etree

from klpbuild.klplib import ibs
from klpbuild.klplib.ibs import get_cs_packages
from klpbuild.plugins.setup import setup_codestreams

CS = "15.6u15"
DEFAULT_DATA = {"cve": None,
                "lp_filter": CS,
                "lp_skips": None,
                "conf": None,
                "no_check": True,
                "archs": None}


def test_list_of_packages():
    # Check if the package gathering mechanism works
    lp = "bsc_" + inspect.currentframe().f_code.co_name
    codestreams = setup_codestreams(lp, DEFAULT_DATA)
    assert len(get_cs_packages(codestreams, Path("random"))) > 0


def test_packages_without_binaries(monkeypatch):
    rpms = ["kernel-default-5.14.21-150500.55.68.x86_64.rpm",
            "kernel-default-devel-5.14.21-150500.55.68.x86_64.rpm",
            "kernel-default-livepatch-devel-5.14.21-150500.55.68.x86_64.rpm"]
    listing = "<binarylist>" + "".join(f'<binary filename="{r}"/>' for r in rpms) + "</binarylist>"

    class FakeOsc:
        def __init__(self, *args, **kwargs):
            self.build = self

        def get_binary_list(self, *args):
            return etree.fromstring(listing)

    monkeypatch.setattr(ibs, "Osc", FakeOsc)
    cs = SimpleNamespace(archs=["x86_64"], get_project_name=lambda: "prj", get_repo=lambda: "repo",
                         get_package_name=lambda: "pkg")

    names = [r.rpm for r in get_cs_packages([cs], Path("random"), also_binaries=False)]
    assert names == rpms[1:]

    names = [r.rpm for r in get_cs_packages([cs], Path("random"), also_binaries=True)]
    assert names == rpms


def test_download_cs_rpms_without_binaries(monkeypatch, tmp_path):
    # Only the devel packages were extracted: there is no base kernel package,
    # so no vmlinux, modules and boot files.
    obj_dir = tmp_path / "x86_64" / "usr" / "src" / "linux-obj"
    obj_dir.mkdir(parents=True)
    (obj_dir / ".config").write_text("devel")
    build_link = tmp_path / "x86_64" / "lib" / "modules" / "5.14.21" / "build"

    cs = SimpleNamespace(get_boot_dir=lambda: tmp_path / "x86_64" / "boot",
                         get_boot_filename=lambda f: f"{f}-5.14.21",
                         get_obj_dir=lambda: obj_dir,
                         get_kernel_build_path=lambda arch: build_link)
    packages = []

    monkeypatch.setattr(ibs, "ARCH", "x86_64")
    monkeypatch.setattr(ibs, "get_datadir", lambda arch="": tmp_path / arch)
    monkeypatch.setattr(ibs, "get_cs_packages", lambda cs_list, dest, binaries: packages.append(binaries) or [])
    monkeypatch.setattr(ibs, "do_work", lambda func, args: None)

    ibs.download_cs_rpms([cs], also_binaries=False)

    assert packages == [False]
    # The .config of the devel package is kept, since there is no other
    assert (obj_dir / ".config").read_text() == "devel"
    # The link used to test the livepatch is created even if lib/modules is not
    assert build_link.is_symlink() and build_link.resolve() == obj_dir.resolve()

    # Recreating it must not fail
    ibs.download_cs_rpms([cs], also_binaries=False)
    assert build_link.is_symlink()

    # With the base kernel package its .config replaces the devel one
    boot = tmp_path / "x86_64" / "boot"
    boot.mkdir()
    (boot / "config-5.14.21").write_text("sle")

    ibs.download_cs_rpms([cs], also_binaries=True)

    assert packages[-1] is True
    assert (obj_dir / ".config").read_text() == "sle"
