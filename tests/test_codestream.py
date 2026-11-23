# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2025 SUSE
# Author: Vincenzo Mezzela

import pytest

from klpbuild.klplib.codestream import Codestream
from klpbuild.klplib.symbol_checker import ElfSymbolChecker
from klpbuild.klplib.utils import ARCHS


def test_wrong_cs_name():
    with pytest.raises(ValueError, match=r"Name format error"):
        Codestream("wrong-filter")


def test_find_obj_path_arch():
    """
    Ensure the returned obj path doesn't contain any architecture info
    """
    cs = Codestream.from_data({
        "name": "15.5u15",
        "project": "SUSE:Maintenance:34200",
        "patchid": "",
        "kernel": "5.14.21-150500.55.68",
        "eol": "2025-11-09",
        "archs": [
            "x86_64",
            "s390x",
            "ppc64le"
        ],
        "files": {
            "net/sched/sch_taprio.c": {
                "module_name": "sch_taprio",
                "config_name": "CONFIG_NET_SCH_TAPRIO",
                "affected_symbols": [
                        "taprio_change"
                ],
                "ibt": False,
                "dup_symbols": {},
                "ext_symbols": {
                    "x86_64": {
                        "sch_taprio": [
                            "advance_sched",
                            "parse_taprio_schedule",
                            "taprio_dequeue_offload",
                            "taprio_dequeue_soft",
                            "taprio_free_sched_cb",
                            "taprio_get_time",
                            "taprio_offload_free",
                            "taprio_parse_clockid",
                            "taprio_peek_offload",
                            "taprio_peek_soft",
                            "taprio_policy",
                            "taprio_set_picos_per_byte"
                        ]
                    }
                },
                "patched_funcs": {}
            }
        },
        "modules": {
            "sch_taprio": {
                "supported": True,
                "blacklisted": False,
                "obj_paths": {
                    # The bug this test guards against is find_obj_path
                    # returning a path that contains the arch name (because
                    # the cache used to be arch-blind). Cache the same
                    # arch-relative path under each arch key.
                    "x86_64":  "lib/modules/5.14.21-150500.55.68-default/kernel/net/sched/sch_taprio.ko",
                    "ppc64le": "lib/modules/5.14.21-150500.55.68-default/kernel/net/sched/sch_taprio.ko",
                    "s390x":   "lib/modules/5.14.21-150500.55.68-default/kernel/net/sched/sch_taprio.ko",
                    "aarch64": "lib/modules/5.14.21-150500.55.68-default/kernel/net/sched/sch_taprio.ko",
                }
            }
        },
        "repo": "SUSE_SLE-15-SP5_Update",
        "configs": {
            "CONFIG_NET_SCH_TAPRIO": {"x86_64":"m","ppc64le":"m","s390x":"m"}
            },
        "required_patches" : ""
    })

    for arch in ARCHS:
        assert arch not in str(cs.find_obj_path(arch, "sch_taprio"))


def test_sle16rt_config():
    cs = Codestream("16.0rtu0", kernel="6.12.0-160000.11")
    config_content = cs.get_config_content()
    assert "CONFIG_RCU_BOOST_DELAY" in config_content


def test_aarch64_config_maps_to_arm64(monkeypatch):
    calls = []

    def fake_read_rpm_file(kernel_version, file_path):
        calls.append((kernel_version, file_path))
        return "CONFIG_FOO=y\n"

    monkeypatch.setattr("klpbuild.klplib.codestream.ksrc_read_rpm_file", fake_read_rpm_file)
    cs = Codestream("16.1u0", kernel="6.12.0-160100.1")
    content = cs.get_config_content("aarch64")
    assert content == "CONFIG_FOO=y\n"
    assert calls == [("6.12.0-160100.1", "config/arm64/default")]


def test_get_file_mod_builtin_arch_config():
    """
    Ensure get_file_mod returns the specified module when the config is an
    architecture/builtin config (e.g. CONFIG_X86=y) rather than overriding it
    with vmlinux.
    """
    cs = Codestream.from_data({
        "name": "15.4u55",
        "project": "SUSE:Maintenance:44719",
        "patchid": "",
        "kernel": "5.14.21-150400.24.222",
        "eol": "2026-12-31",
        "archs": ["x86_64"],
        "files": {
            "arch/x86/kvm/mmu/mmu.c": {
                "config_name": "CONFIG_X86",
                "module_name": "kvm",
                "affected_symbols": ["paging32_page_fault"],
                "ibt": False,
                "dup_symbols": {},
                "ext_symbols": {},
                "patched_funcs": {}
            }
        },
        "modules": {},
        "configs": {
            "CONFIG_X86": {"x86_64": "y"}
        },
        "required_patches": []
    })

    mod = cs.get_file_mod("arch/x86/kvm/mmu/mmu.c", "x86_64")
    assert mod.name == "kvm"
    assert "kvm" in cs.modules
    assert "vmlinux" not in cs.modules


def test_check_symbol_archs_skips_given_arch(monkeypatch):
    """The skipped architecture is the one passed by the caller (the klp-ccp
    target), regardless of the host architecture."""
    cs = Codestream("15.5u15", archs=["x86_64", "ppc64le", "s390x"])

    checked = []

    def fake_check(self, arch, mod, symbols, check_patchable=False):  # pylint: disable=unused-argument
        checked.append(arch)
        return [f"{arch}_sym"]

    monkeypatch.setattr(ElfSymbolChecker, "missing_symbols", fake_check)

    ret = cs.check_symbol_archs(["x86_64", "ppc64le", "s390x"], "vmlinux", ["sym"],
                                "ppc64le", False)

    assert sorted(checked) == ["s390x", "x86_64"]
    assert set(ret) == {"s390x", "x86_64"}


def test_find_obj_path_missing_vmlinux(monkeypatch, tmp_path):
    monkeypatch.setattr("klpbuild.klplib.codestream.get_datadir", lambda arch="": tmp_path / arch)

    cs = Codestream("15.7u5", kernel="6.4.0-150700.53.19")
    with pytest.raises(FileNotFoundError, match="klp-build data --download"):
        cs.find_obj_path("x86_64", "vmlinux")
