# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2026 SUSE

from types import SimpleNamespace

from klpbuild.klplib import data
from klpbuild.klplib.affected_file import AffectedModule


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
