# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2021-2024 SUSE
# Author: Marcos Paulo de Souza <mpdesouza@suse.com>

from concurrent.futures import ThreadPoolExecutor
import functools
from itertools import repeat
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import OrderedDict
from pathlib import Path
from pathlib import PurePath
from threading import Lock
from natsort import natsorted

from klpbuild.klplib import utils
from klpbuild.klplib.affected_file import AffectedFile, AffectedModule
from klpbuild.klplib.utils import data_lock
from klpbuild.klplib.cmd import add_arg_lp_name, add_arg_lp_filter
from klpbuild.klplib.codestreams_data import store_codestreams, get_codestreams_data, get_codestreams_list
from klpbuild.klplib.config import get_workers
from klpbuild.klplib.kernel import (
    get_lp_branch_path, get_kernel_tag_path,
    abort_patch, create_lp_branch, delete_lp_branch, apply_patch,
)
from klpbuild.klplib.klpr_macros import ALL_MACROS as KLPR_MACROS
from klpbuild.klplib.symbol_checker import klp_data_dir, klp_data_in_use, require_covered
from klpbuild.klplib.templ import generate_livepatches

PLUGIN_CMD = "extract"

UNWANTED_MACROS = [
    "__KERNEL__",
    "ARM64_ASM_ARCH",
    "CC_HAVE_ASM_GOTO",
    "CC_USING_PATCHABLE_FUNCTION_ENTRY",
    "CONFIG_CC_HAS_K_CONSTRAINT",
    "KBUILD_MODNAME",
    "MODULE",
    "RETPOLINE"
]

# Symbols that must never be externalized. Each entry is a regex that must
# match the whole symbol name (re.fullmatch), so plain names match exactly and
# prefixes need an explicit wildcard. Note that '.' is a regex wildcard: escape
# it (or use re.escape) when adding names such as "foo.constprop.0".
NON_EXTERNALIZED_SYMS = [
    # Static call trampolines. With the klpr_static_* macro rewriting,
    # references to them should become dead code.
    r"__SCT__\w+",
    # __SCK__might_resched and __SCK__cond_resched being externalized is the
    # result of the might_resched()/cond_resched() macro expansion in klp-ccp,
    # however, the same macro gets rewritten in the postprocessing to its
    # original *_resched()
    r"__SCK__might_resched",
    r"__SCK__cond_resched",
]
_NON_EXTERNALIZED_SYMS_RE = re.compile("|".join(f"(?:{p})" for p in NON_EXTERNALIZED_SYMS))


def register_argparser(subparser):
    extract_opts = subparser.add_parser(
        PLUGIN_CMD, help="Extract initial livepatches"
    )

    add_arg_lp_name(extract_opts)
    add_arg_lp_filter(extract_opts)

    extract_opts.add_argument(
        "--avoid-ext",
        nargs="+",
        type=str,
        default=[],
        help="Functions to be copied into the LP instead of externalizing. "
        "Useful to make sure to include symbols that are optimized in "
        "different architectures",
    )
    extract_opts.add_argument(
        "--no-patches", action="store_true", help="Do not apply patches if they exist"
    )
    extract_opts.add_argument(
        "-k",
        "--klp-ccp-arch",
        type=str,
        default=utils.ARCH,
        choices=["x86_64", "aarch64"],
        help="Architecture target for klp-ccp (default: x86_64)",
    )


def run(lp_name, lp_filter, no_patches, avoid_ext, klp_ccp_arch):
    return extract(lp_name, lp_filter, no_patches, avoid_ext, klp_ccp_arch)


def get_cs_code(lp_name, working_cs, klp_ccp_arch="x86_64"):
    cs_files = {}

    # Mount the cs_files dict
    for cs in working_cs:
        cs_files.setdefault(cs.full_cs_name(), [])

        # Sort the files, since the lists are compared element by element
        for fpath in sorted(cs.get_lp_dir(lp_name, klp_ccp_arch).iterdir()):
            fname = fpath.name
            with open(fpath.absolute(), "r") as fi:
                src = fi.read()

                src = re.sub(r'#include ".+kconfig\.h"\n', "", src)
                # Since 15.4 klp-ccp includes a compiler-version.h header
                src = re.sub(r'#include ".+compiler\-version\.h"\n', "", src)
                # Since RT variants, there is now an definition for auto_type
                src = src.replace(r"#define __auto_type int\n", "")
                # Do not compare the klp-ccp comments
                src = re.sub(r"klp-ccp: .+\.[hc]", "", src)
                # We have problems with externalized symbols on macros. Ignore
                # codestream names specified on paths that are placed on the
                # expanded macros
                src = re.sub(f"{re.escape(str(utils.get_datadir(klp_ccp_arch)))}.+{re.escape(fname)}", "", src)
                # We can have more details that can differ for long expanded
                # macros, like the patterns bellow
                src = re.sub(r"\.lineno = \d+,", "", src)

                # Remove any mentions to klpr_trace, since it's currently
                # buggy in klp-ccp
                src = re.sub(r".+klpr_trace.+", "", src)

                # Reduce the noise from klp-ccp when expanding macros
                src = re.sub(r"__compiletime_assert_\d+", "__compiletime_assert", src)

                # Remove empty lines
                src = "".join([s for s in src.strip().splitlines(True) if s.strip()])

                cs_files[cs.full_cs_name()].append((fname, src))

    return cs_files


def process_make_output(output):
    # Remove the compiler name used to compile the object. The quoting is
    # kept, the command is split following the shell rules later on.
    return re.sub(r'^gcc(-\d+)?\s+', '', output)


# gcc options not supported by klp-ccp
# -flive-patching and -fdump-ipa-clones are only present in upstream gcc
# 15.4u0 options
# -fno-allow-store-data-races and -Wno-zero-length-bounds
# 15.4u1 options
# -mindirect-branch-cs-prefix appear in 15.4u1
# more options to be removed
# -mharden-sls=all
# 15.6 options
# -fmin-function-alignment=16
UNSUPPORTED_GCC_OPTS = {
    "-flive-patching=inline-clone",
    "-fdump-ipa-clones",
    "-fno-allow-store-data-races",
    "-Wno-zero-length-bounds",
    "-mindirect-branch-cs-prefix",
    "-mharden-sls=all",
    "-fmin-function-alignment=16",
    "-Wno-dangling-pointer",
    # s390x arguments
    "-mbackchain",
    "-mpacked-stack",
    "-mindirect-branch-table",
    "-mhotpatch=0,3",
    "-march=z196",
    "-mtune=z13",
}


def split_compile_command(cmd):
    '''
    Split the compile command into arguments as the shell would, so that
    quoted arguments (e.g. -DKBUILD_BASENAME='"foo"') and arguments with
    spaces are kept intact, and drop the options not supported by klp-ccp.
    '''
    try:
        args = shlex.split(cmd)
    except ValueError as exc:
        raise RuntimeError(f"Failed to parse the compile command ({exc}): {cmd}") from exc

    return [arg for arg in args if arg not in UNSUPPORTED_GCC_OPTS]


@functools.cache
def get_make_cc():
    '''
    Return the compiler to be passed to make. It doesn't change during the
    run, so it is only looked up once.
    '''
    gcc_ver = int(subprocess.check_output(["gcc", "-dumpversion"]).decode().strip().split(".", maxsplit=1)[0])
    # gcc12 and higher have a problem with kernel and xrealloc implementation
    if gcc_ver < 12:
        return "gcc"
    # if gcc12 or higher is the default compiler, check if gcc7 is available
    if shutil.which("gcc-7"):
        return "gcc-7"
    raise RuntimeError("Only gcc12 or higher are available, and it's problematic with kernel sources")


def get_make_cmd(out_dir, cs, filename, odir, sdir):
    filename = PurePath(filename)
    file_ = str(filename.with_suffix(".o"))

    log_path = Path(out_dir, "make.out.txt")
    with open(log_path, "w") as f:
        # Corner case for lib directory, that fails with the conventional
        # way of grabbing the gcc args used to compile the file. If then
        # need to ask the make to show the commands for all files inside the
        # directory. Later process_make_output will take care of picking
        # what is interesting for klp-build
        if filename.parent == PurePath("arch/x86/lib") or filename.parent == PurePath("drivers/block/aoe"):
            file_ = str(filename.parent) + "/"

        cc = get_make_cc()

        # Use -C/O= to point make at the source tree directly, bypassing
        # the obj dir wrapper Makefile that hardcodes a relative include
        # path to the (not present) RPM-installed source.
        make_args = [
            "make",
            "-C", str(sdir),
            f"O={odir}",
            "-sn",
            "--ignore-errors",
            f"CC={cc}",
            f"KLP_CS={cs.full_cs_name()}",
            f"HOSTCC={cc}",
            "WERROR=0",
            "CFLAGS_REMOVE_objtool=-Werror",
            file_,
        ]

        f.write(f"Executing make on {odir}\n")
        f.write(" ".join(make_args))
        f.write("\n")
        f.flush()

        ofname = "." + filename.with_suffix(".o.d").name
        ofname = Path(filename.parent, ofname)

        try:
            completed = subprocess.check_output(make_args,
                                                stdin=subprocess.DEVNULL,
                                                stderr=f).decode().strip()
            f.write("Full output of the make command:\n")
            f.write(str(completed))
            f.write("\n")
            f.flush()
        except Exception as exc:
            raise RuntimeError(f"Failed to run make for {cs.full_cs_name()} ({cs.kernel}). Check file {str(log_path)} for more details.") from exc

        # 15.4 onwards changes the regex a little: -MD -> -MMD
        # 15.6 onwards we don't have -isystem.
        #      Also, it's more difficult to eliminate the objtool command
        #      line, so try to search until the fixdep script
        # Escape the paths, they are matched literally
        e_ofname, e_filename = re.escape(str(ofname)), re.escape(str(filename))
        e_file, e_sdir = re.escape(file_), re.escape(str(sdir))
        for regex in [
                rf"(-Wp,(\-MD|\-MMD),{e_ofname}\s+-nostdinc\s+-isystem.*{e_filename});",
                rf"(-Wp,(\-MD|\-MMD),{e_ofname}\s+-nostdinc\s+.*-c -o {e_file} {e_sdir}/{e_filename})\s+;.*fixdep"
                ]:
            f.write(f"Searching for the pattern: {regex}\n")
            f.flush()

            result = re.search(regex, str(completed).strip())
            if result:
                break

            f.write("Not found\n")
            f.flush()

        if not result:
            raise RuntimeError(f"Failed to get the kernel cmdline for file {str(ofname)} in {cs.full_cs_name()}. Check file {str(log_path)} for more details.")

        ret = process_make_output(result.group(1))

        # WORKAROUND: tomoyo security module uses a generated file that is
        # not part of kernel-source. For this reason, add a new option for
        # the backend process to ignore the inclusion of the missing file
        if "tomoyo" in file_:
            ret += " -DCONFIG_SECURITY_TOMOYO_INSECURE_BUILTIN_SETTING"

        # save the cmdline
        f.write(ret)

        return ret


def get_missing_ext_symbols(working_cs, klp_ccp_arch="x86_64"):
    '''
    Find the symbols that were not externalized and report those that
    can be unexternalized.
    '''
    missing_syms = OrderedDict()
    unext_syms = set()

    # Iterate over each codestream, getting each file processed, and all
    # externalized symbols of this file
    for cs in working_cs:
        # Map all symbols related to each obj, to make it check the symbols
        # only once per object
        obj_syms = {}
        for fdata in cs.files.values():
            for obj, syms in fdata.get_ext_symbols(klp_ccp_arch).items():
                obj_syms.setdefault(obj, [])
                obj_syms[obj].extend(syms)

        for obj, syms in obj_syms.items():
            missing = cs.check_symbol_archs(get_codestreams_data('archs'), obj, syms,
                                            klp_ccp_arch, False)
            for arch, arch_syms in missing.items():
                blacklisted = re.findall(r"((?:__SCK__|__traceiter)\w+)",
                                         ' '.join(arch_syms))
                whitelisted = set(blacklisted) ^ set(arch_syms)
                if whitelisted:
                    unext_syms.update(whitelisted)
                if blacklisted:
                    missing_syms.setdefault(arch, {})
                    missing_syms[arch].setdefault(obj, {})
                    missing_syms[arch][obj].setdefault(cs.full_cs_name(), [])
                    missing_syms[arch][obj][cs.full_cs_name()].extend(blacklisted)

    return missing_syms, unext_syms



def get_ext_symbols(out_dir):
    # Generate the list of exported symbols
    exts = []

    for ext_file in ["fun_exts", "obj_exts"]:
        ext_path = Path(out_dir, ext_file)
        if not ext_path.exists():
            continue

        with open(ext_path) as f:
            for l in f:
                l = l.strip()
                if not l.startswith("KALLSYMS") and not l.startswith("KLP_CONVERT"):
                    continue

                _, sym, var, mod = l.split(" ")
                # Module names should not use dashes
                mod = mod.replace("-", "_")

                exts.append((sym, var, mod))

    exts.sort(key=lambda tup: tup[0])

    # store the externalized symbols and module used in this codestream file
    symbols = {}
    for ext in exts:
        sym, mod = ext[0], ext[2]
        if _NON_EXTERNALIZED_SYMS_RE.fullmatch(sym):
            continue
        symbols.setdefault(mod, [])
        symbols[mod].append(sym)

    return symbols


def get_patched_funcs(out_dir, mod_name):
    fpath = Path(out_dir, "patched_funcs")
    if not fpath.exists():
        raise RuntimeError(f"File not found: {fpath}")

    if fpath.stat().st_size == 0:
        raise RuntimeError(f"klp-ccp could not find any of the indicated symbols in {mod_name}")

    with open(fpath) as f:
        # Each line is a symbol patched by klp-ccp
        return [sym.strip() for sym in f if sym.strip()]


def get_cmd_from_json(cs, fname, sdir, arch="x86_64"):
    cc_file = cs.get_obj_dir(arch)/"compile_commands.json"

    # Older codestreams doens't support compile_commands.json, so use make for them
    if not cc_file.exists():
        return None

    data = load_compile_commands(cc_file, tuple(sorted(cs.files.keys())))

    output = find_compile_command(data, fname, cc_file)

    # The arguments found on the file point to '..', since they are generated
    # when the kernel is compiled. Replace the first '..' on each file
    # path by the source directory since klp-ccp needs to reach the files.
    cmd = process_make_output(output)
    return cmd.replace(" ..", f" {str(sdir)}").replace("-I..", f"-I{str(sdir)}")


_cc_cache = {}
_cc_cache_lock = Lock()


def load_compile_commands(cc_file, fnames):
    '''
    Return the compile_commands.json entries that may belong to fnames.

    The file is big and the same one is used for every file of a codestream,
    so parse it only once. Only the entries related to fnames are kept to
    avoid holding the whole file in memory for every codestream.
    '''
    key = (str(cc_file), fnames)

    # One lock per file, so that different codestreams are parsed in parallel
    with _cc_cache_lock:
        entry = _cc_cache.setdefault(key, {"lock": Lock(), "data": None})

    with entry["lock"]:
        if entry["data"] is None:
            with open(cc_file) as f:
                data = json.load(f)
            entry["data"] = [d for d in data
                             if any(d["file"] == fn or d["file"].endswith(f"/{fn}")
                                    for fn in fnames)]
        return entry["data"]


def find_compile_command(entries, fname, cc_file):
    '''
    Return the compile command of fname from the compile_commands.json
    entries.

    First keep the entries whose file path ends with fname, matching only
    after a '/'. This isn't enough to identify the file: kernel/time.c is
    also a suffix of arch/x86/kernel/time.c. So if more than one entry is
    left, pick the one whose command has "-o <fname with .o suffix>". Kbuild
    writes the object path relative to the obj dir, so it is unique per
    source file: kernel/time.o vs arch/x86/kernel/time.o. If the entry is
    still ambiguous, fail instead of guessing.
    '''
    candidates = [d for d in entries
                  if d["file"] == fname or d["file"].endswith(f"/{fname}")]

    if not candidates:
        raise RuntimeError(f"Couldn't find cmdline for {fname} on {str(cc_file)}. Aborting")

    if len(candidates) > 1:
        obj = re.escape(str(PurePath(fname).with_suffix(".o")))
        by_obj = [d for d in candidates
                  if re.search(rf"(^|\s)-o\s+{obj}(\s|$)", d["command"])]
        if by_obj:
            candidates = by_obj

    if len(candidates) > 1:
        files = ", ".join(d["file"] for d in candidates)
        raise RuntimeError(f"Found multiple cmdlines for {fname} on {str(cc_file)}: {files}. Aborting")

    return candidates[0]["command"]


def print_env_vars(fhandle, env):
    fhandle.write("Env vars:\n")

    for k, v in env.items():
        if not k.startswith("KCP"):
            continue

        fhandle.write(f"{k}={v}\n")


def get_patches_dir(lp_name):
    return utils.get_workdir(lp_name)/"fixes"


def remove_patches(lp_name, cs):
    '''
    Remove any leftovers from previous operations.
    '''
    abort_patch()
    delete_lp_branch(lp_name, cs)


def uses_patches(cs, no_patches):
    '''
    Whether the codestream is extracted from its patched LP branch.
    '''
    return not no_patches and cs.needs_patches()


def prepare_patches(lp_name, cs, no_patches):
    '''
    Remove leftovers from previous runs and apply the patches required by the
    codestream. Nothing is done for codestreams extracted from the unpatched
    kernel tag, since their LP branch is never used.
    '''
    if not uses_patches(cs, no_patches):
        return

    remove_patches(lp_name, cs)
    apply_all_patches(lp_name, cs)


def apply_all_patches(lp_name, cs):
    create_lp_branch(lp_name, cs)

    dirs = cs.get_candidate_patches_dirs()
    available_patch_dirs = [Path(get_patches_dir(lp_name))/d for d in dirs]

    # Pick the first directory in available_patch_dirs that exists
    patch_dir = None
    while available_patch_dirs:
        candidate_patch_dir = available_patch_dirs.pop(0)
        if candidate_patch_dir.exists():
            patch_dir = candidate_patch_dir
            break
    assert patch_dir, "Couldn't find a patch directory"

    # Get the patches that need to be applied for the current codestream
    required_patches = set(cs.get_required_patches())

    logging.info("Applying patches on %s(%s) from %s", cs.full_cs_name(), cs.kernel, patch_dir)
    # Here for the ordering we rely on the patches being previouly renamed with a prefix
    for patch in sorted(patch_dir.iterdir()):
        if not str(patch).endswith(".patch"):
            continue

        # Skip if the patch is not required for the current codestream
        patch_name = patch.name.split("-",1)[1] # Drop the prefix from the patch
        if patch_name not in required_patches:
            logging.info("\tDropping %s", patch_name)
            continue

        logging.info("\tApplying %s", patch_name)
        if not apply_patch(str(patch)):
            raise RuntimeError(f"{cs.full_cs_name()}({cs.kernel}): "
                f"Failed to apply patch {patch_name}. Aborting")

        required_patches.discard(patch_name)

    assert not required_patches, "Some required patches have not been applied"


# Get the code for each codestream, removing boilerplate code
def group_equal_files(lp_name, working_cs, klp_ccp_arch="x86_64"):
    cs_equal = []
    processed = []

    cs_files = get_cs_code(lp_name, working_cs, klp_ccp_arch)
    toprocess = list(cs_files.keys())
    while len(toprocess) > 0:
        current_cs_list = []

        # Get an element, and check if it wasn't associated with a previous
        # codestream
        cs = toprocess.pop(0)
        if cs in processed:
            continue

        # last element, it's different from all other codestreams, so add it
        # to the cs_equal alone.
        if not toprocess:
            cs_equal.append([cs])
            break

        # start a new list with the current element to compare with others
        current_cs_list.append(cs)
        data_cs = cs_files[cs]
        len_data = len(data_cs)

        # Compare the file names, and file content between codestrams,
        # trying to find ones that have the same files and contents
        for cs_proc in toprocess:
            data_proc = cs_files[cs_proc]

            if len_data != len(data_proc):
                continue

            ok = True
            for i in range(len_data):
                file, src = data_cs[i]
                file_proc, src_proc = data_proc[i]

                if file != file_proc or src != src_proc:
                    ok = False
                    break

            # cs is equal to cs_proc, with the same number of files, same
            # file names, and the files have the same content. So we don't
            # need to process cs_proc later in the process
            if ok:
                processed.append(cs_proc)
                current_cs_list.append(cs_proc)

        # Append the current list of equal codestreams to a global list to
        # be grouped later
        cs_equal.append(natsorted(current_cs_list))

    # cs_equal will contain a list of lists with codestreams that share the
    # same code
    groups = []
    for cs_list in cs_equal:
        groups.append(utils.classify_codestreams_str(cs_list))

    # Sort between all groups of codestreams
    groups = natsorted(groups)

    groups_dir = utils.get_workdir(lp_name)/"ccp"/klp_ccp_arch
    groups_dir.mkdir(parents=True, exist_ok=True)
    with open(groups_dir/"groups", "w") as f:
        f.write("\n".join(groups))

    logging.info("\nGrouping codestreams that share the same content and files:")
    for group in groups:
        logging.info("\t%s", group)


def cmd_args(lp_name, cs, fname, out_dir, fdata, cmd, avoid_ext, sdir, klp_ccp_arch="x86_64"):
    lp_out = Path(out_dir, cs.lp_out_file(lp_name, fname))

    funcs = ",".join(sorted(fdata.affected_symbols))

    ccp_args = [str(shutil.which("klp-ccp")), "-P", "suse.KlpPolicy",
                f"--compiler={klp_ccp_arch}-gcc-9.1.0", "-i", f"{funcs}",
                "--warning-level=critical", "-o",
                f"{str(lp_out)}", "--"]

    ccp_args.extend(split_compile_command(cmd))

    ccp_args = list(filter(None, ccp_args))

    # Needed, otherwise threads would interfere with each other
    env = os.environ.copy()

    env["KCP_KLP_CONVERT_EXTS"] = "1" if cs.needs_ibt() else "0"
    env["KCP_KBUILD_ODIR"] = str(cs.get_obj_dir(klp_ccp_arch))
    env["KCP_KBUILD_SDIR"] = str(sdir)
    env["KCP_IPA_CLONES_DUMP"] = str(cs.get_ipa_file(fname, klp_ccp_arch))
    env["KCP_WORK_DIR"] = str(out_dir)
    env["KCP_READELF"] = "readelf"
    env["KCP_RENAME_PREFIX"] = "klp"

    obj = cs.get_file_mod(fname, klp_ccp_arch)

    if not klp_data_in_use():
        # klp-ccp parses the kernel binaries and the symvers, which come in the
        # base kernel package. Don't pass the arch and the codestream, so that
        # klp-ccp doesn't use symbols.db, and both tools parse the kernel
        # binaries. This follows the symbol backend used for the symbol checks,
        # so it also applies when klp_data is not available.
        #
        # ``find_obj_path`` resolves and caches the per-arch path on ``obj``; we
        # rely on the path having been populated earlier (during setup), but call
        # it here as a safety net so a missing cache entry does not crash.
        obj_path = obj.get_obj_path(klp_ccp_arch) or str(cs.find_obj_path(klp_ccp_arch, obj.name))
        env["KCP_PATCHED_OBJ"] = str(utils.get_datadir(klp_ccp_arch) / obj_path)
        env["KCP_MOD_SYMVERS"] = str(Path(cs.get_boot_dir(klp_ccp_arch),
                                          f'{cs.get_boot_filename("symvers")}.gz'))
    else:
        # klp-ccp needs the arch and the codestream to look up the symbols in
        # symbols.db, so it doesn't read the kernel binaries nor the symvers,
        # which may not be downloaded. It still needs KCP_PATCHED_OBJ to know the
        # name of the patched object, so pass just the name, without resolving a
        # path. symbols.db stores the module names with underscores, like the
        # kernel.
        env["KCP_ARCH"] = klp_ccp_arch
        env["KCP_CODESTREAM"] = cs.full_cs_name()
        env["KCP_PATCHED_OBJ"] = obj.lp_module_name

        # klp-ccp only looks for symbols.db in KLP_DATA_DIR. Point it to where
        # klp-build found it if it was somewhere else, so that both tools read
        # the same symbols.db.
        data_dir = klp_data_dir()
        if data_dir:
            env["KLP_DATA_DIR"] = data_dir

    # List of symbols that are currently not resolvable for klp-ccp
    avoid_syms = [
        "__xadd_wrong_size",
        "__bad_copy_from",
        "__bad_copy_to",
        "rcu_irq_enter_disabled",
        "rcu_irq_enter_irqson",
        "rcu_irq_exit_irqson",
        "verbose",
        "__write_overflow",
        "__read_overflow",
        "__read_overflow2",
        "__real_strnlen",
        "__real_strlcpy",
        "twaddle",
        "set_geometry",
        "valid_floppy_drive_params",
        "__real_memchr_inv",
        "__real_kmemdup",
        "lockdep_rtnl_is_held",
        "lockdep_rht_mutex_is_held",
        "debug_lockdep_rcu_enabled",
        "lockdep_rcu_suspicious",
        "rcu_read_lock_bh_held",
        "lock_acquire",
        "preempt_count_add",
        "rcu_read_lock_any_held",
        "preempt_count_sub",
        "lock_release",
        "trace_hardirqs_off",
        "trace_hardirqs_on",
        "debug_smp_processor_id",
        "lock_is_held_type",
        "mutex_lock_nested",
        "rcu_read_lock_held",
        "__bad_unaligned_access_size",
        "__builtin_alloca",
        "tls_validate_xmit_skb_sw",
    ]
    # The backlist tells the klp-ccp to always copy the symbol code,
    # instead of externalizing. This helps in cases where different archs
    # have different inline decisions, optimizing and sometimes removing the
    # symbols.
    if avoid_ext:
        avoid_syms.extend(avoid_ext)

    env["KCP_EXT_BLACKLIST"] = ",".join(avoid_syms)

    return ccp_args, env


def _warn_optimized_clone(match, cs, fname):
    opt_symbol_name = match.group(1)
    symbol_name = opt_symbol_name.split(".")[0]
    logging.warning("%s:%s: Symbol %s contains optimized clone: %s",
                    cs.full_cs_name(), fname, symbol_name, opt_symbol_name)
    logging.warning("Make sure to patch all the callers of %s.", symbol_name)


def _warn_ipa_removed(match, cs, fname):
    symbol_name = match.group(1)
    logging.warning("%s:%s: Unable to verify if %s symbol is inlined or not."
                    " Please check manually.",
                    cs.full_cs_name(), fname, symbol_name)


def _collect_dup_symbol(match, cs, fname, arch="x86_64"):
    cs.files[fname].add_dup_symbol(arch, match.group(1))


CCP_WARNING_SPECS = [
    (r'warning: optimized function "([^"]+)" in callgraph', _warn_optimized_clone),
    (r'warning: "([^"]+)" symbol found in ELF but IPA says removed', _warn_ipa_removed),
    (r'conflicting definitions for symbol "([\w_]+)" found in ELF', _collect_dup_symbol),
]


def parse_ccp_warnings(f, start_pos, cs, fname, arch="x86_64"):
    f.seek(start_pos)
    for line in f:
        for pattern, handler in CCP_WARNING_SPECS:
            match = re.search(pattern, line)
            if match:
                if handler == _collect_dup_symbol:
                    handler(match, cs, fname, arch)
                else:
                    handler(match, cs, fname)


def process(lp_name, total, args, avoid_ext, no_patches, klp_ccp_arch="x86_64"):
    i, make_lock, fname, cs, fdata = args

    odir = cs.get_obj_dir(klp_ccp_arch)

    if uses_patches(cs, no_patches):
        sdir = get_lp_branch_path(lp_name, cs)
    else:
        sdir = get_kernel_tag_path(cs.kernel)

    # The header text has two tabs
    cs_info = cs.full_cs_name().ljust(15, " ")
    idx = f"({i}/{total})".rjust(15, " ")

    logging.info("%s %s %s", idx, cs_info, fname)

    out_dir = cs.get_ccp_work_dir(lp_name, fname, klp_ccp_arch)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Make can regenerate fixdep for each file being processed per
    # codestream, so avoid the TXTBUSY error by serializing the 'make -sn'
    # calls. Make is pretty fast, so there isn't a real slow down here.
    cmd = get_cmd_from_json(cs, fname, sdir, klp_ccp_arch)
    if not cmd:
        with make_lock:
            cmd = get_make_cmd(out_dir, cs, fname, odir, sdir)

    args, lenv = cmd_args(lp_name, cs, fname, out_dir, fdata, cmd, avoid_ext, sdir, klp_ccp_arch)

    # Detect and set ibt information. It will be used in the TemplateGen
    if '-fcf-protection' in cmd or cs.needs_ibt():
        cs.files[fname].ibt = True

    out_log = Path(out_dir, "ccp.out.txt")
    with open(out_log, "w+") as f:
        # Write the command line used
        f.write(f"Executing ccp on {odir}\n")
        print_env_vars(f, lenv)
        f.write("\n".join(args) + "\n")
        f.flush()

        start_pos = f.tell()
        try:
            subprocess.run(args, cwd=odir, stdout=f, stderr=f, env=lenv, check=True)
        except Exception as exc:
            raise RuntimeError(f"Error when processing {cs.full_cs_name()}:{fname}. Check file {out_log} for details.") from exc

        parse_ccp_warnings(f, start_pos, cs, fname, klp_ccp_arch)

    lp_out = Path(out_dir, cs.lp_out_file(lp_name, fname))

    cs.files[fname].set_ext_symbols(klp_ccp_arch, get_ext_symbols(out_dir))
    cs.files[fname].set_patched_funcs(klp_ccp_arch, get_patched_funcs(out_dir, fdata.module_name))

    lp_out_cleanup(cs, cs.files[fname], lp_out, sdir, klp_ccp_arch)


def strip_klpr_static_defines(cs, fname, lp_out):
    """
    Drop the ``#define`` lines that klp-ccp emits for the ``klpr_`` macros we
    rewrite (see klplib/klpr_macros.py). Their usages are left untouched so they
    can bind to the definitions emitted by the livepatch template.

    Numbered variants (e.g. ``klpr_static_call0``) cannot be rewritten
    automatically and require manual inspection, so warn about them.
    """
    macros = "|".join(re.escape(m) for m in KLPR_MACROS)

    numbered = re.search(rf"\b(?:{macros})\d+\b", lp_out)
    if numbered:
        logging.warning("%s:%s: Numbered klpr_ macro detected (e.g. %s). "
                        "Manual inspection required.",
                        cs.full_cs_name(), fname, numbered.group(0))

    # klp-ccp's static call macro spans multiple lines (backslash-continued), so
    # consume all the continuation lines as well, not just the first one.
    return re.sub(rf"#define (?:{macros})\b(?:.*\\\n)*.*\n", "", lp_out)


def collect_static_macro_variants(lp_out, macros):
    """
    Return the macros from ``macros`` that are actually invoked in ``lp_out``.

    Matching is anchored on the opening parenthesis so numbered variants
    (``klpr_static_call0(``) are ignored and the shorter ``klpr_static_call``
    does not cross-match the longer ``klpr___raw_static_call`` / ``klpr___static_call_cond``.
    """
    return [m for m in macros if re.search(rf"\b{re.escape(m)}\(", lp_out)]


def lp_out_cleanup(cs, fdata: AffectedFile, lp_out, sdir, arch="x86_64"):
    """
    Open the file, read, seek to the beginning, write the new data, and
    then truncate (which will use the current position in file as the
    size).
    - Remove the local path prefix of the klp-ccp generated comments.
    - Remove #includes with local path prefix. Leftovers headers from klp-ccp.
    - Remove unsupported macro definitions.
    - Remove the attributes left by klp-ccp, since they don't mean much for
      kernel modules.
    - Drop klp-ccp's defines for the ``klpr_`` macros we rewrite (see
      klplib/klpr_macros.py); the livepatch template emits our own definitions
      in their place. Record which macros the file uses so the template only
      emits what's needed.
    - Remove typeof(...) declarations left by klp-ccp.
    - Remove big chunks of empty lines.
    """
    macros = '|'.join(UNWANTED_MACROS)
    orig_file = f"{lp_out}.orig"
    with open(str(lp_out), "r+") as f, open(str(orig_file), "w") as orig:
        file_buf = f.read()
        orig.write(file_buf)
        f.seek(0)
        file_buf = file_buf.replace(f"from {str(sdir)}/", "from ")
        file_buf = re.sub(fr"#include \"{re.escape(str(sdir))}.*\.h\"", '', file_buf)
        file_buf = re.sub(fr"#define\s({macros}).*", '', file_buf)
        file_buf = re.sub(r" __(init|exit)", ' ', file_buf)
        file_buf = re.sub(r'^typeof\(.*?;\n?', '', file_buf, flags=re.MULTILINE | re.DOTALL)
        file_buf = strip_klpr_static_defines(cs, fdata.filename, file_buf)

        # Record the klpr_ macros still used after dropping the defines, so
        # the template can emit matching definitions.
        fdata.set_klpr_macros(arch,
            collect_static_macro_variants(file_buf, KLPR_MACROS))

        file_buf = re.sub(r'\n{3,}', r'\n', file_buf)
        f.write(file_buf)
        f.truncate()


def extract(lp_name, lp_filter, no_patches, avoid_ext, klp_ccp_arch="x86_64"):
    with data_lock():
        start_extract(lp_name, lp_filter, no_patches, avoid_ext, klp_ccp_arch)


def start_extract(lp_name, lp_filter, no_patches, avoid_ext, klp_ccp_arch):
    logging.info("Work directory: %s", utils.get_workdir(lp_name, True))

    filtered_cs = utils.filter_codestreams(lp_filter, get_codestreams_list(), verbose=True)
    working_cs = [cs for cs in filtered_cs if klp_ccp_arch in cs.archs]

    if len(working_cs) == 0:
        if filtered_cs:
            cs_archs = set().union(*(cs.archs for cs in filtered_cs))
            logging.error("None of the codestreams supports %s, the klp-ccp target "
                          "architecture (supported: %s). Use -k to choose another one.",
                          klp_ccp_arch, ", ".join(sorted(cs_archs)))
        else:
            logging.error("No codestreams found")
        sys.exit(1)

    require_covered(working_cs)

    # Make it perform better by spawning a process function per
    # cs/file/funcs tuple, instead of spawning a thread per codestream
    args = []
    i = 1
    make_lock = Lock()
    for cs in working_cs:
        # remove any previously generated files
        shutil.rmtree(cs.get_ccp_dir(lp_name, klp_ccp_arch), ignore_errors=True)

        # Apply patches before the LPs were created
        prepare_patches(lp_name, cs, no_patches)

        for fname, fdata in cs.files.items():
            args.append((i, make_lock, fname, cs, fdata))
            i += 1

    workers = get_workers("extract_workers")
    logging.info("Extracting code using ccp for %s", klp_ccp_arch)
    logging.info("\nGenerating livepatches for %d file(s) using %d workers...", len(args), workers)
    logging.info("\t\tCodestream\tFile")

    with ThreadPoolExecutor(max_workers=workers) as executor:
        try:
            futures = executor.map(process, repeat(lp_name), repeat(len(args)),
                                   args, repeat(avoid_ext), repeat(no_patches), repeat(klp_ccp_arch))
            for future in futures:
                if future:
                    logging.error(future)
        except Exception as exc:
            raise RuntimeError(str(exc)) from exc

    # Save the ext_symbols set by execute
    store_codestreams(lp_name, working_cs)

    # Create the livepatches per codestream
    for cs in working_cs:
        generate_livepatches(lp_name, cs, klp_ccp_arch)
        # Cleanup patches after the LPs were created if they were applied
        if uses_patches(cs, no_patches):
            remove_patches(lp_name, cs)

    logging.info("\nChecking duplicated symbols...")

    # Check for duplicated symbols spotted by klp-ccp
    for cs in working_cs:
        for f, fdata in cs.files.items():
            dup_syms = fdata.get_dup_symbols(klp_ccp_arch)
            if dup_syms:
                logging.warning("%s:%s: Duplicated symbols (check the sympos):",
                                cs.full_cs_name(), f)
                logging.warning("\t%s", ", ".join(dup_syms))

    logging.info("\nChecking the externalized symbols in other architectures...")

    missing, unext = get_missing_ext_symbols(working_cs, klp_ccp_arch)
    if unext:
        logging.info("\nUnexternalyzing symbols:\n%s\n", ', '.join(unext))
        start_extract(lp_name, lp_filter, no_patches,
                      avoid_ext + list(unext), klp_ccp_arch)
        sys.exit(0)

    if missing:
        with open(utils.get_workdir(lp_name)/"missing_syms", "w") as f:
            f.write(json.dumps(missing, indent=4))

        logging.warning("Symbols not found:")
        logging.warning(json.dumps(missing, indent=4))

    group_equal_files(lp_name, working_cs, klp_ccp_arch)

    logging.info("\nDone. Extract finished.")
