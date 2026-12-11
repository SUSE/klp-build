# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2021-2024 SUSE
# Author: Marcos Paulo de Souza

import argparse
import inspect
import json
import logging
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

import tests.utils as tests_utils
from klpbuild.klplib import symbol_checker
from klpbuild.klplib import utils
from klpbuild.klplib.affected_file import AffectedFile, AffectedModule
from klpbuild.klplib.codestream import Codestream
from klpbuild.klplib.codestreams_data import load_codestreams
from klpbuild.klplib.klpr_macros import (ALL_MACROS, SIMPLE_MACROS,
                                         STATIC_CALL_MACROS)
from klpbuild.plugins.extract import (
    cmd_args,
    extract,
    collect_static_macro_variants,
    find_compile_command,
    get_cs_code,
    get_ext_symbols,
    get_patched_funcs,
    lp_out_cleanup,
    parse_ccp_warnings,
    prepare_patches,
    process_make_output,
    register_argparser,
    split_compile_command,
    strip_klpr_static_defines,
)
from klpbuild.plugins import extract as extract_mod
from klpbuild.plugins.setup import run as setup
from tests.utils import FakeCS


def _make_fdata(ext_symbols=None, patched_funcs=None, arch="x86_64"):
    """Create an AffectedFile with ext_symbols/patched_funcs set for testing."""
    f = AffectedFile("test.c")
    if ext_symbols is not None:
        f.set_ext_symbols(arch, ext_symbols)
    if patched_funcs is not None:
        f.set_patched_funcs(arch, patched_funcs)
    return f

def test_get_patched_funcs_missing_file(tmp_path):
    with pytest.raises(RuntimeError, match="File not found"):
        get_patched_funcs(tmp_path, "test_mod")

def test_get_patched_funcs_empty_file(tmp_path):
    (tmp_path / "patched_funcs").write_text("")
    with pytest.raises(RuntimeError, match="klp-ccp could not find any of the indicated symbols"):
        get_patched_funcs(tmp_path, "test_mod")

def test_get_patched_funcs_success(tmp_path):
    (tmp_path / "patched_funcs").write_text("foo\nbar\nbaz\n\n")
    result = get_patched_funcs(tmp_path, "test_mod")
    assert result == ["foo", "bar", "baz"]

    assert "gamma" not in result


def test_compile_commands_enoent():
    """
    Check if the extraction fails when a file isn't found on
    compile_commands.json file
    """

    lp = "bsc_" + inspect.currentframe().f_code.co_name
    cs = "15.6u16"

    setup_args = {
        "cve" : None,
        "lp_name": lp,
        "lp_filter": cs,
        "no_check": True,
        "archs": {utils.ARCH},
        "conf": "CONFIG_HID",
        "module": "vmlinux",
        "file_funcs": [["drivers/hid/hid-core.c", "hid_alloc_report_buf"]],
        "mod_file_funcs": [],
        "conf_mod_file_funcs": [],
        "full_checks": False,
    }
    setup(**setup_args)

    # rename the entry on files to a filename that doesn't exists (hid_core.c)
    data = tests_utils.get_codestreams_file(lp)
    file_funcs = data["codestreams"][cs]["files"].pop("drivers/hid/hid-core.c")
    data["codestreams"][cs]["files"]["drivers/hid/hid_core.c"] = file_funcs

    # write back the changed codestreams.json file
    with open(utils.get_workdir(lp) / "codestreams.json", "r+") as f:
        f.seek(0)
        f.write(json.dumps(data, indent=4))
        f.truncate()

    # reload the codestreams after the change
    load_codestreams(lp)

    # Now it should fail with hid_core.c that doesn't exists on compile_commands.json
    with pytest.raises(
        RuntimeError,
        match=r"Couldn't find cmdline for drivers/hid/hid_core.c on.*compile_commands.json. Aborting",
    ):
        extract(lp_name=lp, lp_filter=cs, no_patches=True, avoid_ext=[])


def test_detect_opt_clone(caplog):
    lp = "bsc_" + inspect.currentframe().f_code.co_name
    cs = "15.4u45"

    setup_args = {
        "cve" : None,
        "lp_name": lp,
        "lp_filter": cs,
        "no_check": True,
        "archs": {utils.ARCH},
        "conf": "CONFIG_BT",
        "module": "bluetooth",
        "file_funcs": [["net/bluetooth/l2cap_sock.c", "l2cap_sock_kill"]],
        "mod_file_funcs": [],
        "conf_mod_file_funcs": [],
        "full_checks": False,
    }
    setup(**setup_args)

    with caplog.at_level(logging.WARNING):
        extract(lp_name=lp, lp_filter=cs, no_patches=True, avoid_ext=[])

    assert "Symbol l2cap_sock_kill contains optimized clone" in caplog.text


# ── strip_klpr_static_defines ────────────────────────────────────────────────

def test_strip_klpr_static_defines_drops_defines_keeps_usages():
    """klp-ccp's #define lines are dropped; usages are left intact."""
    cs = Codestream("15.4u0")
    content = "#define klpr_static_key_false(key) static_key_false(key)\n" \
              "#define klpr_static_call(name) something(name)\n" \
              "#define klpr___raw_static_call(name) something(name)\n" \
              "#define klpr___static_call_cond(name) something(name)\n" \
              "if (klpr_static_key_false(&my_key)) {\n" \
              "    do_something();\n" \
              "}\n" \
              "klpr_static_call(my_func)(arg1);"
    expected = "if (klpr_static_key_false(&my_key)) {\n" \
               "    do_something();\n" \
               "}\n" \
               "klpr_static_call(my_func)(arg1);"

    assert strip_klpr_static_defines(cs, "test.c", content) == expected

def test_strip_klpr_static_defines_drops_multiline_define():
    """A backslash-continued klp-ccp define is dropped in full."""
    cs = Codestream("15.4u0")
    content = "#define klpr_static_call(name)\t\t\t\\\n" \
              "({\t\t\t\t\t\t\\\n" \
              "\tvoid *func = READ_ONCE(STATIC_CALL_KEY(name).func);\t\\\n" \
              "\tvoid __static_call_nop(void) { }\t\t\\\n" \
              "\tif (!func)\t\t\t\t\\\n" \
              "\t\tfunc = &__static_call_nop;\t\t\\\n" \
              "\t(typeof(STATIC_CALL_TRAMP(name))*)func;\t\\\n" \
              "})\n" \
              "klpr_static_call(my_func)(arg1);\n"
    expected = "klpr_static_call(my_func)(arg1);\n"

    assert strip_klpr_static_defines(cs, "test.c", content) == expected

def test_strip_klpr_static_defines_unrelated_content():
    """Verify that unrelated text is not touched."""
    cs = Codestream("15.4u0")
    content = "static int my_var = 0;\n" \
              "if (some_other_function(klpr_static_key_false))"

    assert strip_klpr_static_defines(cs, "test.c", content) == content

def test_strip_klpr_static_defines_numbered_warning(caplog):
    """Verify that a numbered static key generates a warning."""
    cs = Codestream("15.4u0")
    content = "if (klpr_static_key_false0(&my_key))"

    strip_klpr_static_defines(cs, "test.c", content)
    assert "Numbered klpr_ macro detected" in caplog.text
    assert "15.4u0:test.c" in caplog.text

@pytest.mark.parametrize("macro", ALL_MACROS)
def test_strip_klpr_static_defines_registry(macro):
    """The klp-ccp define of every registered macro is dropped."""
    cs = Codestream("15.4u0")
    content = f"#define {macro}(x) something(x)\n{macro}(a);\n"
    assert strip_klpr_static_defines(cs, "test.c", content) == f"{macro}(a);\n"

def test_strip_klpr_static_defines_numbered_call_warning(caplog):
    """Verify that a numbered static call generates a warning."""
    cs = Codestream("15.4u0")
    content = "klpr_static_call0(my_func)(arg1);"

    strip_klpr_static_defines(cs, "test.c", content)
    assert "Numbered klpr_ macro detected" in caplog.text
    assert "15.4u0:test.c" in caplog.text

def test_strip_klpr_static_defines_numbered_raw_cond_warning(caplog):
    """Numbered raw/cond static call variants also warn."""
    cs = Codestream("15.4u0")
    for content in ("klpr___raw_static_call0(f)(a);",
                    "klpr___static_call_cond0(f)(a);"):
        strip_klpr_static_defines(cs, "test.c", content)
    assert "Numbered klpr_ macro detected" in caplog.text


# ── collect_static_macro_variants ────────────────────────────────────────────

def test_collect_static_macro_variants_calls():
    """Only invoked call macros are reported; numbered variants are ignored."""
    content = "klpr_static_call(a)(x);\n" \
              "klpr___static_call_cond(b)(y);\n" \
              "klpr_static_call0(c)(z);"  # numbered -> ignored
    assert collect_static_macro_variants(content, STATIC_CALL_MACROS) == \
        ["klpr_static_call", "klpr___static_call_cond"]

def test_collect_static_macro_variants_no_cross_match():
    """klpr_static_call must not match the longer raw/cond variants."""
    content = "klpr___raw_static_call(a)(x);\n" \
              "klpr___static_call_cond(b)(y);"
    assert collect_static_macro_variants(content, STATIC_CALL_MACROS) == \
        ["klpr___raw_static_call", "klpr___static_call_cond"]

def test_collect_static_macro_variants_keys():
    content = "if (klpr_static_key_true(&k)) {}"
    assert collect_static_macro_variants(content, tuple(SIMPLE_MACROS)) == \
        ["klpr_static_key_true"]

def test_collect_static_macro_variants_might_resched():
    content = "klpr_might_resched();\nklpr_might_resched0();\n" \
              "__might_resched(__FILE__, __LINE__, 0);"
    assert collect_static_macro_variants(content, ALL_MACROS) == \
        ["klpr_might_resched"]

def test_strip_klpr_static_defines_might_resched():
    """klp-ccp's (possibly multi-line) might_resched define is dropped."""
    cs = Codestream("15.4u0")
    content = "#define klpr_might_resched() do {\t\\\n" \
              "\tklpr_static_call(might_resched)();\t\\\n" \
              "} while (0)\n" \
              "klpr_might_resched();\n"
    assert strip_klpr_static_defines(cs, "test.c", content) == \
        "klpr_might_resched();\n"

def test_strip_klpr_static_defines_numbered_might_resched_warning(caplog):
    cs = Codestream("15.4u0")
    strip_klpr_static_defines(cs, "test.c", "klpr_might_resched0();")
    assert "Numbered klpr_ macro detected" in caplog.text

def test_collect_static_macro_variants_cond_resched():
    content = "klpr_cond_resched();\nklpr_cond_resched0();"
    assert collect_static_macro_variants(content, ALL_MACROS) == \
        ["klpr_cond_resched"]

def test_strip_klpr_static_defines_cond_resched():
    """klp-ccp's (possibly multi-line) cond_resched define is dropped."""
    cs = Codestream("15.4u0")
    content = "#define klpr_cond_resched() ({\t\\\n" \
              "\t__might_resched(__FILE__, __LINE__, 0);\t\\\n" \
              "\tklpr_static_call(cond_resched)();\t\\\n" \
              "})\n" \
              "klpr_cond_resched();\n"
    assert strip_klpr_static_defines(cs, "test.c", content) == \
        "klpr_cond_resched();\n"

def test_strip_klpr_static_defines_numbered_cond_resched_warning(caplog):
    cs = Codestream("15.4u0")
    strip_klpr_static_defines(cs, "test.c", "klpr_cond_resched0();")
    assert "Numbered static key/call detected" in caplog.text

def test_collect_static_macro_variants_addressable():
    content = "KLPR___ADDRESSABLE(sym)\nKLPR___ADDRESSABLE0(sym)"
    assert collect_static_macro_variants(content, ALL_MACROS) == \
        ["KLPR___ADDRESSABLE"]

def test_strip_klpr_static_defines_addressable():
    """klp-ccp's (possibly multi-line) __ADDRESSABLE define is dropped."""
    cs = Codestream("15.4u0")
    content = "#define KLPR___ADDRESSABLE(sym) \\\n" \
              "\tstatic void * __addressable_##sym = (void *)&sym\n" \
              "KLPR___ADDRESSABLE(foo)\n"
    assert strip_klpr_static_defines(cs, "test.c", content) == \
        "KLPR___ADDRESSABLE(foo)\n"

def test_strip_klpr_static_defines_numbered_addressable_warning(caplog):
    cs = Codestream("15.4u0")
    strip_klpr_static_defines(cs, "test.c", "KLPR___ADDRESSABLE0(sym)")
    assert "Numbered klpr_ macro detected" in caplog.text

def test_collect_static_macro_variants_none():
    assert collect_static_macro_variants("no macros here", STATIC_CALL_MACROS) == []


# ── get_ext_symbols ────────────────────────────────────────────────────────────


def test_get_ext_symbols_empty_directory(tmp_path):
    """No fun_exts / obj_exts files → empty dict."""
    assert get_ext_symbols(tmp_path) == {}


def test_get_ext_symbols_kallsyms_line(tmp_path):
    """KALLSYMS lines are parsed and stored under the correct module."""
    (tmp_path / "fun_exts").write_text("KALLSYMS sym1 var1 vmlinux\n")
    assert get_ext_symbols(tmp_path) == {"vmlinux": ["sym1"]}


def test_get_ext_symbols_klp_convert_line(tmp_path):
    """KLP_CONVERT lines are parsed the same way as KALLSYMS."""
    (tmp_path / "fun_exts").write_text("KLP_CONVERT sym2 var2 vmlinux\n")
    assert get_ext_symbols(tmp_path) == {"vmlinux": ["sym2"]}


def test_get_ext_symbols_skips_non_matching_lines(tmp_path):
    """Lines not starting with KALLSYMS or KLP_CONVERT are ignored."""
    content = "# comment\nSOMETHING sym3 var3 vmlinux\nKALLSYMS sym4 var4 vmlinux\n"
    (tmp_path / "fun_exts").write_text(content)
    result = get_ext_symbols(tmp_path)
    assert result == {"vmlinux": ["sym4"]}


def test_get_ext_symbols_dash_replaced_by_underscore(tmp_path):
    """Module names with dashes are normalised (dash → underscore)."""
    (tmp_path / "fun_exts").write_text("KALLSYMS sym5 var5 my-module\n")
    result = get_ext_symbols(tmp_path)
    assert "my_module" in result
    assert "my-module" not in result


def test_get_ext_symbols_vmlinux_stays_vmlinux(tmp_path):
    """'vmlinux' is not a module; it is kept as-is."""
    (tmp_path / "fun_exts").write_text("KALLSYMS sym6 var6 vmlinux\n")
    result = get_ext_symbols(tmp_path)
    assert "vmlinux" in result


def test_get_ext_symbols_symbols_sorted_alphabetically(tmp_path):
    """Symbols within a module are sorted by name."""
    content = "KALLSYMS zzz_sym var1 vmlinux\nKALLSYMS aaa_sym var2 vmlinux\n"
    (tmp_path / "fun_exts").write_text(content)
    result = get_ext_symbols(tmp_path)
    assert result["vmlinux"] == ["aaa_sym", "zzz_sym"]


def test_get_ext_symbols_fun_exts_and_obj_exts_combined(tmp_path):
    """Symbols from both fun_exts and obj_exts are merged."""
    (tmp_path / "fun_exts").write_text("KALLSYMS func_sym var1 vmlinux\n")
    (tmp_path / "obj_exts").write_text("KALLSYMS obj_sym var2 vmlinux\n")
    result = get_ext_symbols(tmp_path)
    assert "func_sym" in result["vmlinux"]
    assert "obj_sym" in result["vmlinux"]


def test_get_ext_symbols_grouped_by_module(tmp_path):
    """Symbols from different modules are stored under their own key."""
    content = "KALLSYMS sym_a var1 vmlinux\nKALLSYMS sym_b var2 my-mod\n"
    (tmp_path / "fun_exts").write_text(content)
    result = get_ext_symbols(tmp_path)
    assert "vmlinux" in result
    assert "my_mod" in result


def test_get_ext_symbols_skips_non_externalized(tmp_path):
    """Symbols matching NON_EXTERNALIZED_SYMS (e.g. __SCT__*) are dropped."""
    content = "KALLSYMS __SCT__foo var1 vmlinux\nKALLSYMS normal_sym var2 vmlinux\n"
    (tmp_path / "fun_exts").write_text(content)
    assert get_ext_symbols(tmp_path) == {"vmlinux": ["normal_sym"]}


def test_get_ext_symbols_non_externalized_requires_full_match(tmp_path):
    """Patterns must match the whole symbol name, not a substring."""
    (tmp_path / "fun_exts").write_text("KALLSYMS my__SCT__foo var1 vmlinux\n")
    assert get_ext_symbols(tmp_path) == {"vmlinux": ["my__SCT__foo"]}


def test_get_ext_symbols_non_externalized_exact_name(tmp_path, monkeypatch):
    """Plain names in the list match exactly, not as prefixes."""
    monkeypatch.setattr(extract_mod, "_NON_EXTERNALIZED_SYMS_RE",
                        re.compile(r"(?:__SCT__\w+)|(?:blocked_sym)"))
    content = ("KALLSYMS blocked_sym var1 vmlinux\n"
               "KALLSYMS blocked_sym_foo var2 vmlinux\n")
    (tmp_path / "fun_exts").write_text(content)
    assert get_ext_symbols(tmp_path) == {"vmlinux": ["blocked_sym_foo"]}


# ── lp_out_cleanup ─────────────────────────────────────────────────────────────

def _make_lp_out(tmp_path, content):
    lp_out = tmp_path / "livepatch.c"
    lp_out.write_text(content)
    return lp_out


def test_lp_out_cleanup_creates_orig_file(tmp_path):
    """A .orig backup is written next to the livepatch file."""
    lp_out = _make_lp_out(tmp_path, "content\n")
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    assert (tmp_path / "livepatch.c.orig").exists()


def test_lp_out_cleanup_orig_preserves_original_content(tmp_path):
    """The .orig file contains the unmodified original content."""
    original = "static __init int foo(void) {}\n"
    lp_out = _make_lp_out(tmp_path, original)
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    assert (tmp_path / "livepatch.c.orig").read_text() == original


def test_lp_out_cleanup_removes_local_path_from_comments(tmp_path):
    """'from {sdir}/' prefixes in klp-ccp comments are stripped."""
    sdir = tmp_path / "kernel"
    lp_out = _make_lp_out(tmp_path, f"/* klp-ccp: from {sdir}/drivers/net/foo.c */\n")
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, sdir)
    content = lp_out.read_text()
    assert str(sdir) not in content
    assert "from drivers/net/foo.c" in content


def test_lp_out_cleanup_removes_local_includes(tmp_path):
    """#include lines with the local sdir path are removed; others stay."""
    sdir = tmp_path / "kernel"
    lp_out = _make_lp_out(
        tmp_path,
        f'#include "{sdir}/include/foo.h"\n#include <linux/module.h>\n',
    )
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, sdir)
    content = lp_out.read_text()
    assert f'#include "{sdir}' not in content
    assert "#include <linux/module.h>" in content


def test_lp_out_cleanup_removes_unwanted_macros(tmp_path):
    """#define lines for UNWANTED_MACROS are removed."""
    lp_out = _make_lp_out(
        tmp_path,
        "#define __KERNEL__\n"
        "#define MODULE\n"
        "#define KBUILD_MODNAME foo\n"
        "#define CC_USING_PATCHABLE_FUNCTION_ENTRY 1\n"
        "#define CONFIG_CC_HAS_K_CONSTRAINT 1\n"
        "#define ARM64_ASM_ARCH armv8.5-a\n",
    )
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    content = lp_out.read_text()
    assert "#define __KERNEL__" not in content
    assert "#define MODULE" not in content
    assert "#define KBUILD_MODNAME" not in content
    assert "#define CC_USING_PATCHABLE_FUNCTION_ENTRY" not in content
    assert "#define CONFIG_CC_HAS_K_CONSTRAINT" not in content
    assert "#define ARM64_ASM_ARCH" not in content


def test_lp_out_cleanup_removes_init_exit_attributes(tmp_path):
    """' __init' and ' __exit' markers are removed from function signatures."""
    lp_out = _make_lp_out(tmp_path, "static __init int foo(void)\n{\n}\n")
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    assert "__init" not in lp_out.read_text()


def test_lp_out_cleanup_removes_typeof_variable_declaration(tmp_path):
    """A 'typeof(TYPE) VAR;' declaration, where a variable name follows the
    closing paren before the semicolon, is removed in full."""
    lp_out = _make_lp_out(
        tmp_path,
        "typeof(klpp_ulpi_register_interface) klpp_ulpi_register_interface;\n"
        "static int foo(void)\n{\n}\n",
    )
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    content = lp_out.read_text()
    assert "typeof(" not in content
    assert "klpp_ulpi_register_interface" not in content
    assert "static int foo(void)" in content


def test_lp_out_cleanup_keeps_indented_typeof(tmp_path):
    """Only lines starting with 'typeof(' at column 0 are removed; indented
    occurrences (e.g. inside a function body) are left untouched."""
    lp_out = _make_lp_out(
        tmp_path, "static int foo(void)\n{\n\ttypeof(bar) x;\n}\n"
    )
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    assert "typeof(bar) x;" in lp_out.read_text()


def test_lp_out_cleanup_collapses_multiple_empty_lines(tmp_path):
    """Three or more consecutive blank lines are collapsed to one."""
    lp_out = _make_lp_out(tmp_path, "line1\n\n\n\nline2\n")
    lp_out_cleanup(Codestream("15.4u0"), _make_fdata(), lp_out, tmp_path)
    assert "\n\n\n" not in lp_out.read_text()


def test_lp_out_cleanup_records_klpr_macros(tmp_path):
    """Used klpr_ macros are recorded per-arch after their defines are dropped."""
    lp_out = _make_lp_out(
        tmp_path,
        "#define klpr_static_key_true(key) static_key_true(key)\n"
        "#define klpr_static_call(name) something(name)\n"
        "if (klpr_static_key_true(&k))\n"
        "\tklpr_static_call(f)(a);\n",
    )
    fdata = _make_fdata()
    lp_out_cleanup(Codestream("15.4u0"), fdata, lp_out, tmp_path, "aarch64")
    assert fdata.get_klpr_macros("aarch64") == \
        ["klpr_static_call", "klpr_static_key_true"]
    assert fdata.get_klpr_macros("x86_64") == []
    assert "#define klpr_" not in lp_out.read_text()


# ── parse_ccp_warnings ─────────────────────────────────────────────────────────

def test_parse_ccp_warnings_optimized_clone(tmp_path, caplog):
    """Optimized-clone warning logs the clone name and a follow-up reminder."""
    fname = "net/bluetooth/l2cap_sock.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        start_pos = f.tell()
        f.write('warning: optimized function "l2cap_sock_kill.cold" in callgraph\n')

        with caplog.at_level(logging.WARNING):
            parse_ccp_warnings(f, start_pos, cs, fname)

    assert "Symbol l2cap_sock_kill contains optimized clone: l2cap_sock_kill.cold" in caplog.text
    assert "Make sure to patch all the callers of l2cap_sock_kill." in caplog.text


def test_parse_ccp_warnings_ipa_removed(tmp_path, caplog):
    """IPA-removed warning logs the symbol name."""
    fname = "kernel/sched/core.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        start_pos = f.tell()
        f.write('warning: "rcu_read_lock_held" symbol found in ELF but IPA says removed\n')

        with caplog.at_level(logging.WARNING):
            parse_ccp_warnings(f, start_pos, cs, fname)

    assert "Unable to verify if rcu_read_lock_held symbol is inlined or not. Please check manually." in caplog.text


def test_parse_ccp_warnings_dup_symbol(tmp_path):
    """Conflicting-definition line appends the symbol to AffectedFile.dup_symbols."""
    fname = "net/ipv4/tcp_input.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        start_pos = f.tell()
        f.write('conflicting definitions for symbol "sk_filter_trim_cap" found in ELF\n')
        parse_ccp_warnings(f, start_pos, cs, fname)

    assert cs.files[fname].get_dup_symbols("x86_64") == ["sk_filter_trim_cap"]


def test_parse_ccp_warnings_no_warnings(tmp_path, caplog):
    """Non-matching lines produce no log output and no side effects."""
    fname = "fs/ext4/inode.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        start_pos = f.tell()
        f.write("info: everything is fine\n")
        f.write("note: nothing to see here\n")

        with caplog.at_level(logging.WARNING):
            parse_ccp_warnings(f, start_pos, cs, fname)

    assert caplog.text == ""
    # AffectedFile.dup_symbols is always present (default {}); no warning
    # handler should have appended anything.
    assert cs.files[fname].get_dup_symbols("x86_64") == []


def test_parse_ccp_warnings_multiple_types(tmp_path, caplog):
    """All three warning types in the same file are each handled."""
    fname = "net/core/sock.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        start_pos = f.tell()
        f.write('warning: optimized function "tcp_v4_connect.isra.0" in callgraph\n')
        f.write('warning: "lockdep_rtnl_is_held" symbol found in ELF but IPA says removed\n')
        f.write('conflicting definitions for symbol "nf_conntrack_in" found in ELF\n')
        f.write("unrelated output line\n")

        with caplog.at_level(logging.WARNING):
            parse_ccp_warnings(f, start_pos, cs, fname)

    assert "Symbol tcp_v4_connect contains optimized clone: tcp_v4_connect.isra.0" in caplog.text
    assert "Unable to verify if lockdep_rtnl_is_held symbol is inlined or not. Please check manually." in caplog.text
    assert cs.files[fname].get_dup_symbols("x86_64") == ["nf_conntrack_in"]


def test_parse_ccp_warnings_respects_start_pos(tmp_path):
    """Lines written before start_pos are not parsed."""
    fname = "drivers/scsi/sd.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        # Write a dup-symbol line BEFORE start_pos — must be ignored
        f.write('conflicting definitions for symbol "sd_probe" found in ELF\n')
        start_pos = f.tell()
        f.write('conflicting definitions for symbol "sd_open" found in ELF\n')
        parse_ccp_warnings(f, start_pos, cs, fname)

    assert cs.files[fname].get_dup_symbols("x86_64") == ["sd_open"]


def test_parse_ccp_warnings_multiple_dup_symbols(tmp_path):
    """Multiple conflicting-definition lines all append to dup_symbols."""
    fname = "mm/slub.c"
    cs = FakeCS({fname: AffectedFile(fname)})
    log = tmp_path / "ccp.out.txt"

    with open(log, "w+") as f:
        start_pos = f.tell()
        f.write('conflicting definitions for symbol "kmem_cache_alloc" found in ELF\n')
        f.write('conflicting definitions for symbol "kmem_cache_free" found in ELF\n')
        parse_ccp_warnings(f, start_pos, cs, fname)

    assert cs.files[fname].get_dup_symbols("x86_64") == ["kmem_cache_alloc", "kmem_cache_free"]


def test_extract_argparser_klp_ccp_arch():
    """Verify that both -k and --klp-ccp-arch parse correctly."""
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    register_argparser(sub)

    args_short = parser.parse_args(["extract", "-n", "test_lp", "-k", "aarch64"])
    assert args_short.klp_ccp_arch == "aarch64"

    args_long = parser.parse_args(["extract", "-n", "test_lp", "--klp-ccp-arch", "aarch64"])
    assert args_long.klp_ccp_arch == "aarch64"

    args_default = parser.parse_args(["extract", "-n", "test_lp"])
    assert args_default.klp_ccp_arch == utils.ARCH


# ── find_compile_command ───────────────────────────────────────────────────────


def _cc_entry(src):
    obj = src.removesuffix(".c") + ".o"
    return {"directory": "/build", "file": f"../{src}",
            "command": f"gcc -c -o {obj} ../{src}"}


def test_find_compile_command_does_not_match_path_suffix():
    """kernel/time.c must not pick the entry of arch/x86/kernel/time.c,
    even when that one comes first."""
    entries = [_cc_entry("arch/x86/kernel/time.c"), _cc_entry("kernel/time.c")]

    cmd = find_compile_command(entries, "kernel/time.c", "cc.json")

    assert cmd == "gcc -c -o kernel/time.o ../kernel/time.c"


# ── get_cs_code ────────────────────────────────────────────────────────────────


class _LpDirCS:
    def __init__(self, name, lp_dir):
        self._name = name
        self._lp_dir = lp_dir

    def full_cs_name(self):
        return self._name

    def get_lp_dir(self, _lp_name, _arch):
        return self._lp_dir


def test_get_cs_code_returns_files_sorted(tmp_path, monkeypatch):
    """Files are returned in a stable order, so that codestreams with the same
    content compare equal regardless of the directory listing order."""
    monkeypatch.setattr("klpbuild.plugins.extract.utils.get_datadir", lambda _arch: tmp_path / "data")

    names = ["livepatch_b.c", "kbuild", "livepatch_a.c", "livepatch.h"]
    dirs = {}
    for cs_name, order in [("15.4u0", names), ("15.4u1", list(reversed(names)))]:
        lp_dir = tmp_path / cs_name
        lp_dir.mkdir()
        for name in order:
            (lp_dir / name).write_text(f"content of {name}\n")
        dirs[cs_name] = lp_dir

    cs_files = get_cs_code("lp", [_LpDirCS(n, d) for n, d in dirs.items()])

    assert [f for f, _ in cs_files["15.4u0"]] == sorted(names)
    assert cs_files["15.4u0"] == cs_files["15.4u1"]


# ── patches handling ───────────────────────────────────────────────────────────


class _PatchCS:
    kernel = "5.14.21"

    def __init__(self, patches, dirs=("15.4u0", "15.4")):
        self._patches = patches
        self._dirs = list(dirs)

    def full_cs_name(self):
        return "15.4u0"

    def needs_patches(self):
        return bool(self._patches)

    def get_required_patches(self):
        return self._patches[:]

    def get_candidate_patches_dirs(self):
        return self._dirs


@pytest.mark.parametrize("patches,no_patches,expected", [
    (["fix.patch"], False, ["remove", "apply"]),
    (["fix.patch"], True, []),
    ([], False, []),
])
def test_prepare_patches_only_for_codestreams_needing_them(monkeypatch, patches, no_patches, expected):
    calls = []
    monkeypatch.setattr("klpbuild.plugins.extract.remove_patches", lambda *_: calls.append("remove"))
    monkeypatch.setattr("klpbuild.plugins.extract.apply_all_patches", lambda *_: calls.append("apply"))

    prepare_patches("lp", _PatchCS(patches), no_patches)

    assert calls == expected


# ── compile command splitting ──────────────────────────────────────────────────


def test_split_compile_command_keeps_arguments_with_spaces():
    cmd = "gcc -DFOO='\"a b\"' -include \"/path with space/x.h\" -c -o a.o a.c"

    assert split_compile_command(process_make_output(cmd)) == [
        '-DFOO="a b"', "-include", "/path with space/x.h", "-c", "-o", "a.o", "a.c"]


def test_split_compile_command_drops_whole_options_only():
    """Options are only dropped when the whole argument matches."""
    cmd = "gcc -march=z196 -march=z196x -fdump-ipa-clones-extra -c a.c"

    assert split_compile_command(process_make_output(cmd)) == [
        "-march=z196x", "-fdump-ipa-clones-extra", "-c", "a.c"]


def _cmd_args_inputs(tmp_path):
    def find_obj_path(arch, mod):
        # With klp_data the kernel binaries may not be downloaded
        raise FileNotFoundError(mod)

    cs = SimpleNamespace(
        needs_ibt=lambda: False,
        full_cs_name=lambda: "15.4u0",
        lp_out_file=lambda lp, f: f"{lp}_{f}",
        get_obj_dir=lambda arch: tmp_path / "obj",
        get_ipa_file=lambda f, arch: tmp_path / "ipa",
        get_boot_dir=lambda arch: tmp_path / "boot",
        get_boot_filename=lambda f: f,
        get_file_mod=lambda f, arch: AffectedModule.vmlinux(),
        find_obj_path=find_obj_path,
    )
    fdata = SimpleNamespace(affected_symbols={"foo"})
    args = ("lp", cs, "test.c", tmp_path, fdata, "gcc -c test.c", [], tmp_path)
    return cs, args


def test_cmd_args_kernel_binaries(monkeypatch, tmp_path):
    cs, args = _cmd_args_inputs(tmp_path)

    # klp-ccp reads the symbols from symbols.db, it doesn't need the kernel
    # binaries nor the symvers, only the name of the patched object
    monkeypatch.setattr("klpbuild.plugins.extract.klp_data_in_use", lambda: True)
    _, env = cmd_args(*args)
    assert env["KCP_ARCH"] == "x86_64" and env["KCP_CODESTREAM"] == "15.4u0"
    assert env["KCP_PATCHED_OBJ"] == "vmlinux"
    assert "KCP_MOD_SYMVERS" not in env

    cs.get_file_mod = lambda f, arch: AffectedModule("fs/ext4/ext4")
    _, env = cmd_args(*args)
    assert env["KCP_PATCHED_OBJ"] == "ext4"

    # symbols.db knows the module of nvme-core.ko as nvme_core
    cs.get_file_mod = lambda f, arch: AffectedModule("drivers/nvme/host/nvme-core")
    _, env = cmd_args(*args)
    assert env["KCP_PATCHED_OBJ"] == "nvme_core"

    # ELF backend (forced, or klp_data is not available): klp-ccp parses the
    # kernel binaries, so they must be resolved
    monkeypatch.setattr("klpbuild.plugins.extract.klp_data_in_use", lambda: False)
    cs.get_file_mod = lambda f, arch: AffectedModule.vmlinux()
    cs.find_obj_path = lambda arch, mod: Path("lib/modules/vmlinux")
    _, env = cmd_args(*args)
    assert "KCP_ARCH" not in env and "KCP_CODESTREAM" not in env
    assert env["KCP_PATCHED_OBJ"].endswith("lib/modules/vmlinux")
    assert env["KCP_MOD_SYMVERS"].endswith("symvers.gz")


def test_cmd_args_klp_data_dir(klp_data, monkeypatch, tmp_path):
    cs, args = _cmd_args_inputs(tmp_path)
    monkeypatch.setattr(symbol_checker, "get_datadir", lambda arch=None: Path("/data"))

    # symbols.db found through KLP_DATA_DIR: klp-ccp gets it unchanged
    monkeypatch.setenv("KLP_DATA_DIR", "/user/dir")
    _, env = cmd_args(*args)
    assert env["KLP_DATA_DIR"] == "/user/dir"

    # Not in KLP_DATA_DIR but in the data_dir of klp-build: klp-ccp must read
    # the same symbols.db as klp-build
    symbol_checker._klp_data_source.cache_clear()
    klp_data.needs_data_dir = True
    _, env = cmd_args(*args)
    assert env["KLP_DATA_DIR"] == "/data"

    # ELF backend: klp-ccp doesn't use symbols.db, nothing is added
    symbol_checker._klp_data_source.cache_clear()
    monkeypatch.setenv("KLPBUILD_NO_KLP_DATA", "1")
    monkeypatch.delenv("KLP_DATA_DIR")
    cs.find_obj_path = lambda arch, mod: Path("lib/modules/vmlinux")
    _, env = cmd_args(*args)
    assert "KLP_DATA_DIR" not in env
