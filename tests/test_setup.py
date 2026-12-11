# SPDX-License-Identifier: GPL-2.0-only # # Copyright (C) 2021-2024 SUSE
# Author: Marcos Paulo de Souza

import contextlib
import inspect
import logging
from types import SimpleNamespace

import pytest

from klpbuild.plugins import setup as setup_plugin
from klpbuild.plugins.setup import run as setup, setup_manual
from klpbuild.klplib.affected_file import AffectedModule
from klpbuild.klplib.codestream import Codestream
from klpbuild.klplib import utils
from tests.utils import get_codestreams_file

CS = "15.5u40"
DEFAULT_DATA = {"lp_filter": CS, "conf": "CONFIG_TUN", "no_check": True}


def test_missing_file_funcs():
    with pytest.raises(ValueError, match=r"You need to specify at least one of the file-funcs variants!"):
        setup_manual({}, utils.ARCHS, None, None, [], [], [])


def test_missing_conf_prefix(caplog):
    with pytest.raises(SystemExit):
        file_funcs = [["drivers/net/tuna.c", "tun_chr_ioctl", "tun_free_netdev"]]
        setup_manual([Codestream(CS)], utils.ARCHS, "TUN", None, file_funcs, [], [])
    assert "Invalid config 'TUN': Missing CONFIG_ prefix" in caplog.text


def _assert_tun_file(fdat):
    assert fdat.module_name == "tun"
    assert fdat.config_name == "CONFIG_TUN"
    assert fdat.affected_symbols == {"tun_chr_ioctl", "tun_free_netdev"}


def test_file_funcs_ok():
    # Check for multiple variants of file-funcs
    cs = Codestream(CS)

    setup_manual([cs], utils.ARCHS, "CONFIG_TUN", "tun",
                 [["drivers/net/tun.c", "tun_chr_ioctl", "tun_free_netdev"]], [], [])
    _assert_tun_file(cs.files["drivers/net/tun.c"])

    setup_manual([cs], utils.ARCHS, "CONFIG_TUN", "tun", [],
                 [["tun", "drivers/net/tun1.c", "tun_chr_ioctl", "tun_free_netdev"]], [])
    _assert_tun_file(cs.files["drivers/net/tun1.c"])

    setup_manual([cs], utils.ARCHS, "CONFIG_TUN", "tun", [], [],
                 [["CONFIG_TUN", "tun", "drivers/net/tun2.c", "tun_chr_ioctl", "tun_free_netdev"]])
    _assert_tun_file(cs.files["drivers/net/tun2.c"])


def test_non_existent_file():
    with pytest.raises(RuntimeError, match=r".*: File drivers/net/tuna.c not found"):
        lp = "bsc_" + inspect.currentframe().f_code.co_name

        setup_args = {
            "cve" : None,
            "lp_name" : lp,
            "archs" : utils.ARCHS,
            "module" : "tun",
            "file_funcs" : [["drivers/net/tuna.c", "tun_chr_ioctl", "tun_free_netdev"]],
            "mod_file_funcs" : [],
            "conf_mod_file_funcs" : [],
            "full_checks": False,
            **DEFAULT_DATA
        }
        setup(**setup_args)


def test_non_existent_module():
    lp = "bsc_" + inspect.currentframe().f_code.co_name
    with pytest.raises(RuntimeError, match=r"Module not found: tuna"):
        lp = "bsc_" + inspect.currentframe().f_code.co_name

        setup_args = {
            "cve" : None,
            "lp_name" : lp,
            "archs" : utils.ARCHS,
            "module" : "tuna",
            "file_funcs" : [["drivers/net/tun.c", "tun_chr_ioctll", "tun_free_netdev"]],
            "mod_file_funcs" : [],
            "conf_mod_file_funcs" : [],
            "full_checks": False,
            **DEFAULT_DATA
        }
        setup(**setup_args)


def test_invalid_sym(caplog):
    lp = "bsc_" + inspect.currentframe().f_code.co_name
    with caplog.at_level(logging.WARNING):
        lp = "bsc_" + inspect.currentframe().f_code.co_name

        setup_args = {
            "cve" : None,
            "lp_name" : lp,
            "archs" : utils.ARCHS,
            "module" : "tun",
            "file_funcs" : [["drivers/net/tun.c", "tun_chr_ioctll", "tun_free_netdev"]],
            "mod_file_funcs" : [],
            "conf_mod_file_funcs" : [],
            "full_checks": False,
            **DEFAULT_DATA
        }
        setup(**setup_args)

    # As the symbol is not found on any arch, don't print any message
    assert "Symbols tun_chr_ioctll not found on tun" not in caplog.text


def test_valid_micro_patchid():
    # Make sure that patchid is informed for SLE MICRO
    lp = "bsc_" + inspect.currentframe().f_code.co_name
    micro_cs = "6.0u32"
    micro_data = {"lp_filter": micro_cs, "conf": "CONFIG_TUN", "no_check": True}

    setup_args = {
        "cve" : None,
        "lp_name" : lp,
        "archs" : utils.ARCHS,
        "module" : "tun",
        "file_funcs" : [["drivers/net/tun.c", "tun_chr_ioctl", "tun_free_netdev"]],
        "mod_file_funcs" : [],
        "conf_mod_file_funcs" : [],
        "full_checks": False,
        **micro_data
    }
    setup(**setup_args)

    cs_conf = get_codestreams_file(lp)["codestreams"][micro_cs]

    assert cs_conf["patchid"]


def test_valite_conf_mod_file_funcs():
    # Check that passing mod-file-funcs can create entries differently from general
    # --module and --file-funcs
    cs = Codestream(CS)
    setup_manual([cs], utils.ARCHS, "CONFIG_NET_SCH_QFQ", "sch_qfq",
                 [["net/sched/sch_qfq.c", "qfq_change_class"]],
                 [["btsdio", "drivers/bluetooth/btsdio.c",
                   "btsdio_probe", "btsdio_remove"]], [])

    sch = cs.files["net/sched/sch_qfq.c"]
    bts = cs.files["drivers/bluetooth/btsdio.c"]
    assert sch.config_name == bts.config_name
    assert sch.module_name == "sch_qfq"
    assert bts.module_name == "btsdio"

    setup_manual([cs], utils.ARCHS, "CONFIG_NET_SCH_QFQ", "sch_qfq",
                 [["net/sched/sch_qfq.c", "qfq_change_class"]], [],
                 [["CONFIG_BT_HCIBTSDIO", "btsdio",
                   "drivers/bluetooth/btsdio.c", "btsdio_probe", "btsdio_remove"]])

    sch = cs.files["net/sched/sch_qfq.c"]
    bts = cs.files["drivers/bluetooth/btsdio.c"]
    assert sch.config_name == "CONFIG_NET_SCH_QFQ"
    assert sch.module_name == "sch_qfq"
    assert bts.config_name == "CONFIG_BT_HCIBTSDIO"
    assert bts.module_name == "btsdio"


def test_symbol_with_noinstr(caplog):
    # Make sure we error out in the case of a configuration entry that is not enabled
    # on a codestream
    # Make sure that we detect when a symbol cannot be patched on setup phase
    lp = "bsc_" + inspect.currentframe().f_code.co_name

    lp_default_data = {"lp_filter": CS, "conf": "CONFIG_SUSE_KERNEL", "no_check": True}
    for arch in ["x86_64", "ppc64le", "s390x"]:
        with pytest.raises(SystemExit):
            setup_args = {
                "cve" : None,
                "lp_name": lp,
                "archs": [arch],
                "module": "vmlinux",
                "file_funcs": [["kernel/time/timekeeping.c", "__ktime_get_real_seconds"]],
                "mod_file_funcs": [],
                "conf_mod_file_funcs": [],
                "full_checks": True,
                **lp_default_data
            }
            setup(**setup_args)

    assert "Symbol __ktime_get_real_seconds has tracing disabled." in caplog.text


def test_symbol_with_noinstr_ibt():
    # IBT enabled kernels can have functions with an offset shifted by 4 bytes
    # when the funciton has ENDBR instructions. Make sure klp-build handles it
    # correctly
    lp = "bsc_" + inspect.currentframe().f_code.co_name

    lp_default_data = {"lp_filter": "16.0rtu1", "conf": "CONFIG_IO_URING", "no_check": True}
    setup_args = {
        "cve" : None,
        "lp_name": lp,
        "archs": ["x86_64"],
        "module": "vmlinux",
        "file_funcs": [["io_uring", "io_link_skb"]],
        "mod_file_funcs": [],
        "conf_mod_file_funcs": [],
        "full_checks": False,
        **lp_default_data
    }
    setup(**setup_args)


def test_boot_dir():
    cs = Codestream("16.0rtu0", kernel="6.12.0-160000.11")
    # For SLFO codestreams, we get the boot files from the usr/lib/modules
    assert "modules" in str(cs.get_boot_dir())

    cs = Codestream("15.7u5", kernel="6.4.0-150700.53.19.1")
    # In the old method, we need to point to /boot inside the codestream data
    assert "boot" in str(cs.get_boot_dir())


def test_boot_dir_and_filenames():
    cs = Codestream("16.0rtu0", kernel="6.12.0-160000.11")
    # For SLFO codestreams, we get the boot files from the usr/lib/modules
    assert "modules" in str(cs.get_boot_dir())
    # For SLFO codestreams, the filenames of the boot files do not contain the
    # kernel version suffix
    assert "config" == cs.get_boot_filename("config")
    assert "symvers" == cs.get_boot_filename("symvers")
    assert "vmlinux" == cs.get_boot_filename("vmlinux")

    cs = Codestream("15.7u5", kernel="6.4.0-150700.53.19.1")
    # In the old method, we need to point to /boot inside the codestream data
    assert "boot" in str(cs.get_boot_dir())
    # We older codestreams the boot files contains the kernel version as
    # suffix
    assert "config-6.4.0" in cs.get_boot_filename("config")
    assert "symvers-6.4.0" in cs.get_boot_filename("symvers")
    assert "vmlinux-6.4.0" in cs.get_boot_filename("vmlinux")


def test_get_mod_file_path():
    cs = Codestream("15.7u5", kernel="6.4.0-150700.53.19")
    assert "kernel/net/bluetooth/bluetooth" == str(cs.get_mod_file_path("x86_64", "bluetooth"))
    assert "kernel/net/bluetooth/bluetooth" == str(cs.get_mod_file_path("x86_64", "net/bluetooth/bluetooth"))


def test_find_obj_path():
    cs = Codestream("15.7u5", kernel="6.4.0-150700.53.19")
    assert "lib/modules/6.4.0-150700.53.19-default/kernel/net/bluetooth/bluetooth.ko.zst" == str(
        cs.find_obj_path("x86_64", "bluetooth")
    )
    assert "lib/modules/6.4.0-150700.53.19-default/kernel/net/bluetooth/bluetooth.ko.zst" == str(
        cs.find_obj_path("x86_64", "net/bluetooth/bluetooth")
    )

    cs = Codestream("16.0u0", kernel="6.12.0-160000.5")
    assert "usr/lib/modules/6.12.0-160000.5-default/kernel/net/bluetooth/bluetooth.ko.zst" == str(
        cs.find_obj_path("x86_64", "net/bluetooth/bluetooth")
    )


def test_setup_warns_unsupported_module_once_per_arch(klp_data, monkeypatch, tmp_path, caplog):
    """
    The module check runs once per codestream, module and arch, whatever the
    symbol backend, not once per affected file. It runs again for each
    codestream, since a module can be supported in some codestreams only.
    """
    monkeypatch.setattr(setup_plugin.utils, "get_workdir", lambda lp_name: tmp_path)
    monkeypatch.setattr(setup_plugin, "generate_commit_msg_file", lambda lp_name: None)
    monkeypatch.setattr(setup_plugin, "store_codestreams", lambda lp_name, codestreams: None)

    mod = AffectedModule("drivers/foo/unsupported")
    fdata = SimpleNamespace(config_name="CONFIG_FOO", affected_symbols={"foo"})

    def codestream(name):
        return SimpleNamespace(
            kernel="5.14.21-150400.24.1",
            full_cs_name=lambda: name,
            files={"drivers/foo/a.c": fdata, "drivers/foo/b.c": fdata},
            configs={"CONFIG_FOO": SimpleNamespace(archs=lambda: ["x86_64", "s390x"])},
            check_file_exists=lambda f: True,
            get_ipa_file=lambda f: tmp_path / "ipa",
            get_file_mod=lambda f, arch: mod,
            check_symbol_archs=lambda *args: {},
        )

    # Both codestreams are in the klp_data fake
    klp_data.targets = ("15.4u0", "15.5u0")

    with caplog.at_level(logging.WARNING):
        setup_plugin.setup_project_files("lp", [codestream("15.4u0"), codestream("15.5u0")], False)

    warning = "Module drivers/foo/unsupported is not supported by SLE"
    # Once per arch (2) for each codestream, not for each of the 2 files
    assert caplog.text.count(f"15.4u0 (5.14.21-150400.24.1): {warning}") == 2
    assert caplog.text.count(f"15.5u0 (5.14.21-150400.24.1): {warning}") == 2


def test_setup_requires_codestreams_covered_after_archs(monkeypatch):
    # The codestreams must be in klp_data only for the architectures that are
    # affected by the livepatch, so the check comes after dropping the others.
    calls = []
    codestreams = ["cs"]

    monkeypatch.setattr(setup_plugin, "setup_codestreams", lambda lp_name, data: codestreams)
    monkeypatch.setattr(setup_plugin, "setup_manual", lambda *args: calls.append("manual"))
    monkeypatch.setattr(setup_plugin, "setup_archs", lambda cs: calls.append("archs"))
    monkeypatch.setattr(setup_plugin, "require_covered", lambda cs: calls.append(("covered", cs)))
    monkeypatch.setattr(setup_plugin, "setup_project_files", lambda *args: calls.append("files"))
    monkeypatch.setattr(setup_plugin, "data_lock", lambda: contextlib.nullcontext())

    setup_plugin.run("bsc_test", None, True, ["x86_64"], None, "CONFIG_FOO", "foo", None,
                     None, None, False)

    assert calls == ["manual", "archs", ("covered", codestreams), "files"]

    # An uncovered codestream stops the setup before the project files are created
    calls.clear()

    def uncovered(cs):
        raise RuntimeError("not in symbols.db")

    monkeypatch.setattr(setup_plugin, "require_covered", uncovered)

    with pytest.raises(RuntimeError, match="symbols.db"):
        setup_plugin.run("bsc_test", None, True, ["x86_64"], None, None, None, None,
                         None, None, False)

    assert calls == ["archs"]
