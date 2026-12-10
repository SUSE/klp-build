# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2026 SUSE

"""
Symbol and module checks against the kernel binaries of a codestream.

``klpbuild`` needs to answer a few questions about the kernel binaries of a
codestream: is a symbol found in vmlinux or in a given module, is a module
supported, ... :class:`SymbolChecker` defines those questions, so that the
answer can come from different symbol backends without the callers having to
care:

* :class:`KlpDataSymbolChecker` queries the pre-synced ``symbols.db`` through
  the ``klp_data`` bindings. It is fast, and is used when it is available.
* :class:`ElfSymbolChecker` parses the kernel binaries with pyelftools, which
  requires reading and decompressing them on every run.

:func:`get_symbol_checker` picks the one to use.
"""

import bisect
import dataclasses
import functools
import logging
import os
import sys
from abc import ABC, abstractmethod
from pathlib import PurePosixPath

from klpbuild.klplib.affected_file import AffectedModule
from klpbuild.klplib.utils import (check_module_unsupported, get_all_symbols_from_object,
                                   get_datadir, get_elf_object)


class SymbolCheckError(RuntimeError):
    """The requested codestream, arch or module could not be looked up."""


# How to check the symbols when klp_data can't answer
_ELF_HINT = "set KLPBUILD_NO_KLP_DATA=1 to parse the ELF objects instead"


def _populate_hint(cs_name=""):
    """
    Tell how to get symbols.db with klp-data: pull it, or build it with sync,
    for the codestream ``cs_name`` if given.
    """
    sync = f"klp-data sync {cs_name}".rstrip()
    return f"Run 'klp-data pull' or '{sync}'"


def _not_covered(what, cs_name=""):
    """
    Tell that ``what`` (codestreams, or a codestream and arch) is not covered
    by symbols.db, and how to populate it.
    """
    return f"{what}: not found in klp_data symbols.db. {_populate_hint(cs_name)} to populate it"


class SymbolChecker(ABC):
    """
    Answer symbol and module queries for one codestream.

    A codestream, arch or module that cannot be looked up must be reported
    with an exception, never as a symbol that is not found.
    :class:`SymbolCheckError` is the exception to use for that.
    """

    def __init__(self, cs):
        # The :class:`Codestream` the queries refer to.
        self.cs = cs

    @abstractmethod
    def missing_symbols(self, arch, mod, symbols, check_patchable=False):
        """
        Return the symbols of ``symbols`` that are not found in ``mod``.

        ``mod`` is the bare name of the object (``"vmlinux"`` or a module name
        like ``"fs/ext4/ext4"``). A symbol is found only if ``mod`` defines it:
        an undefined reference to a symbol is not a definition. A symbol
        defined more than once in the object is found, but a warning is
        logged. When ``check_patchable`` is set, implementations that are able
        to must also verify that the symbols of vmlinux can be traced, and
        therefore livepatched.
        """

    @abstractmethod
    def module_unsupported(self, arch, mod):
        """Return True if the module ``mod`` is not supported by SLE."""

    def _warn_duplicated(self, arch, symbol, mod):
        """Warn that ``symbol`` is defined more than once in ``mod``."""
        logging.warning("%s-%s (%s): symbol %s duplicated on %s", self.cs.full_cs_name(),
                        arch, self.cs.kernel, symbol, mod)

    @abstractmethod
    def missing_in_vmlinux(self, arch, symbols):
        """Return the symbols of ``symbols`` that are not defined in vmlinux."""


class ElfSymbolChecker(SymbolChecker):
    """Answer the queries by parsing the kernel binaries with pyelftools."""

    def __check_patchable_sym(self, arch, name, sym, trace_addrs):
        val = sym["st_value"]

        # For IBT enabled kernels, some functions might have ENDBR instructions
        # at the first offset of the symbol. To make the check catch all cases,
        # always check for the trace addr and also the same trace addr - 4, to
        # match the symbol table on functions that don't have the IBT enabled.
        for val in [sym["st_value"], sym["st_value"] + 4]:
            pos = bisect.bisect_left(trace_addrs, val)

            # Check if the symbol was found
            if pos != len(trace_addrs) and trace_addrs[pos] == val:
                return

        logging.error("%s-%s (%s): Symbol %s has tracing disabled.", self.cs.full_cs_name(), arch, self.cs.kernel, name)
        sys.exit(1)

    # On ppc64le the trace_address points to symbol descriptor table, and not
    # the symbol itself, so we need to check for the address range
    def __check_patchable_sym_ppc64le(self, arch, name, sym, trace_addrs):
        code_start = sym["st_value"]
        code_end = code_start + sym["st_size"]

        pos = bisect.bisect_left(trace_addrs, code_start)
        if pos == len(trace_addrs) or trace_addrs[pos] > code_end:
            logging.error("%s-%s (%s): Symbol %s has tracing disabled.",  self.cs.full_cs_name(),
                          arch, self.cs.kernel, name)
            sys.exit(1)

    def __get_trace_addresses(self, arch, elf_obj):
        # Get all addresses related to the functions that can be traced/livepatched
        # and populate an array for later inspection
        symtab = elf_obj.get_section_by_name(".symtab")

        start_mcount = symtab.get_symbol_by_name("__start_mcount_loc")[0]
        stop_mcount = symtab.get_symbol_by_name("__stop_mcount_loc")[0]

        sec = elf_obj.get_section(start_mcount["st_shndx"])

        start = start_mcount["st_value"] - sec["sh_addr"]
        stop = stop_mcount["st_value"] - sec["sh_addr"]

        order = "big" if arch == "s390x" else "little"

        sec_data = sec.data()[start:stop]
        syms = []

        for i in range(0, len(sec_data), 8):
            ptr = sec_data[i:i+8]

            data = int.from_bytes(ptr, byteorder=order)
            if data > 0:
                syms.append(data)

        syms.sort()

        return syms

    # Return all the symbols not found per arch/obj
    def missing_symbols(self, arch, mod, symbols, check_patchable=False):
        ret = []

        obj = get_datadir(arch) / self.cs.find_obj_path(arch, mod)
        elf_obj = get_elf_object(obj)

        trace_addrs = []

        # Get the addresses of the traceable objects on vmlinux
        if mod == AffectedModule.VMLINUX and check_patchable:
            trace_addrs = self.__get_trace_addresses(arch, elf_obj)

        symtab = elf_obj.get_section_by_name(".symtab")

        for symbol in symbols:
            # get_symbol_by_name() returns None if the symbol is not found, or
            # the list of its entries. Only the definitions count: an entry in
            # SHN_UNDEF is a reference to a symbol defined somewhere else.
            syms = [sym for sym in symtab.get_symbol_by_name(symbol) or []
                    if str(sym["st_shndx"]) != "SHN_UNDEF"]
            if not syms:
                ret.append(symbol)
                continue

            if len(syms) > 1:
                self._warn_duplicated(arch, symbol, mod)

            # If len(syms) == 1 means that we found a unique symbol, which is
            # what we expect

            # Check if the symbol itself can be traced. There are cases where
            # the symbol is found, but it was instructed to not be possible
            # to trace, so we can't livepatch it either
            # For now only check this on vmlinux. The support for modules
            # required applying relocation, which is far more complicated.
            #
            # This method is called on setup and extraction phase, but check
            # is only necessary for setup, since the extractor knows if a symbol
            # is traceable or not.
            #
            # TODO: implement support for modules as well
            if trace_addrs:
                # The symbol is unique, so we can grab the first entry safely
                # TODO: missing support for aarch64
                if arch in ["x86_64", "s390x"]:
                    self.__check_patchable_sym(arch, symbol, syms[0], trace_addrs)

                elif arch in ["ppc64le"]:
                    self.__check_patchable_sym_ppc64le(arch, symbol, syms[0], trace_addrs)

        return ret

    def module_unsupported(self, arch, mod):
        mod_path = self.cs.find_obj_path(arch, mod)

        # Validate if the module being livepatched is supported or not
        return check_module_unsupported(arch, mod_path)

    def missing_in_vmlinux(self, arch, symbols):
        vmlinux_path = get_datadir(arch) / self.cs.find_obj_path(arch, AffectedModule.VMLINUX)
        vmlinux_syms = get_all_symbols_from_object(vmlinux_path, True)

        missing_syms = []
        for sym in symbols:
            if sym not in vmlinux_syms:
                missing_syms.append(sym)

        return missing_syms


class KlpDataSymbolChecker(SymbolChecker):
    """
    Answer the queries from ``symbols.db``, through the ``klp_data`` bindings.

    ``symbols.db`` is populated with ``klp-data pull`` or ``klp-data sync``, the
    bindings only read it.

    Differences with :class:`ElfSymbolChecker` to be aware of:

    * symbols.db does not record unnamed symbols, section and file symbols
      and compiler-generated names (``.L*``, ``$*``, ``CSWTCH.*``,
      ``__UNIQUE_ID_*``, ``__pfx_*``, ``__addressable_*``, ``__ksymtab_*``),
      so those are always reported as missing.
    * The patchable check needs the trace addresses of vmlinux, which are not
      in symbols.db, so it can't be done. A warning is logged instead.
    * Both ``supported=no`` and ``supported=external`` make a module
      unsupported.
    """

    def __init__(self, cs, source):
        super().__init__(cs)
        # The opened symbols.db (a :class:`_KlpDataSource`), shared by the
        # checkers of a run, like the warnings already logged, so that each
        # one is logged only once, and not for every module and arch.
        self.db = source.db
        self.klp_data = source.klp_data
        self.warned = source.warned

    @staticmethod
    def __module_name(mod):
        # klpbuild carries modules as paths relative to the kernel tree (like
        # "fs/ext4/ext4"), klp_data expects the bare name ("ext4"). The names
        # are stored with underscores, like the kernel does: the module of
        # nvme-core.ko is nvme_core. Same rule as AffectedModule.lp_module_name.
        name = PurePosixPath(str(mod)).name.replace("-", "_")

        # "all" is a keyword of klp_data: it can't be used to select a module.
        if name == "all":
            raise SymbolCheckError("A module named 'all' can't be looked up with klp_data")

        return name

    def __query(self, func, arch, *args, **kwargs):
        cs_name = self.cs.full_cs_name()
        try:
            return func(cs_name, arch, *args, **kwargs)
        except self.klp_data.TargetNotFoundError as e:
            raise SymbolCheckError(f"{_not_covered(f'{cs_name} ({arch})', cs_name)}, "
                                   f"or {_ELF_HINT} ({e}).") from e
        except self.klp_data.ModuleNotFoundError as e:
            raise SymbolCheckError(f"{cs_name} ({arch}): module not found in klp_data symbols.db ({e})") from e

    def __defined_count(self, arch, symbol, module):
        occs = self.__query(self.db.get_sym, arch, symbol, module=module)
        return sum(o.defined for o in occs)

    def missing_symbols(self, arch, mod, symbols, check_patchable=False):
        if check_patchable and "patchable" not in self.warned:
            self.warned.add("patchable")
            logging.warning("Can't check if the symbols can be livepatched (patchable check)"
                            " with klp_data. Set KLPBUILD_NO_KLP_DATA=1 to do it.")

        module = self.__module_name(mod)

        ret = []
        for symbol in symbols:
            count = self.__defined_count(arch, symbol, module)
            if count == 0:
                ret.append(symbol)
            elif count > 1:
                self._warn_duplicated(arch, symbol, mod)

        return ret

    def module_unsupported(self, arch, mod):
        # vmlinux is always supported
        if mod == AffectedModule.VMLINUX:
            return False

        module = self.__module_name(mod)
        return not self.__query(self.db.get_module, arch, module).supported

    def missing_in_vmlinux(self, arch, symbols):
        return [sym for sym in symbols
                if not self.__defined_count(arch, sym, AffectedModule.VMLINUX)]

    def is_covered(self, arch):
        """
        Return whether ``symbols.db`` covers the codestream and arch. The
        symbol used for the lookup doesn't matter, only whether they're covered.
        """
        cs_name = self.cs.full_cs_name()
        try:
            self.db.get_sym(cs_name, arch, "printk", module=AffectedModule.VMLINUX)
        except self.klp_data.TargetNotFoundError:
            return False
        except self.klp_data.ModuleNotFoundError as e:
            # klp-data stores vmlinux together with the codestream and arch, so
            # this means symbols.db is broken
            raise SymbolCheckError(f"{cs_name} ({arch}): in klp_data symbols.db, but vmlinux is "
                                   f"missing ({e}). {_populate_hint(cs_name)} to rebuild it.") from e

        return True


@dataclasses.dataclass
class _KlpDataSource:
    """symbols.db opened through the klp_data bindings, shared by the checkers of a run."""

    # The klp_data module (for its exceptions), and the KlpData instance
    # reading symbols.db
    klp_data: object
    db: object
    # The directory symbols.db was found in, if it isn't $KLP_DATA_DIR but the
    # data_dir of klp-build
    data_dir: str | None = None
    # The warnings already logged by the checkers
    warned: set = dataclasses.field(default_factory=set)


def _open_klp_data(klp_data):
    """
    Open symbols.db from $KLP_DATA_DIR. If the variable is not set, or
    symbols.db is not there, look for it in the data_dir of klp-build.
    """
    try:
        return _KlpDataSource(klp_data, klp_data.KlpData())
    except FileNotFoundError as e:
        logging.debug("klp_data: %s. Looking for symbols.db in %s", e, get_datadir())

    # Raises FileNotFoundError too if it isn't there either
    data_dir = str(get_datadir())
    source = _KlpDataSource(klp_data, klp_data.KlpData(data_dir=data_dir), data_dir)

    # Setting KLP_DATA_DIR to a directory without symbols.db is likely a mistake
    if os.environ.get("KLP_DATA_DIR"):
        logging.warning("symbols.db not found in KLP_DATA_DIR (%s), using the one in %s instead.",
                        os.environ["KLP_DATA_DIR"], data_dir)

    return source


def _klp_data_disabled():
    """
    Return whether klp_data was disabled with ``KLPBUILD_NO_KLP_DATA``. An
    empty value, 0, false or no leaves it enabled.
    """
    value = os.environ.get("KLPBUILD_NO_KLP_DATA", "")
    return value.strip().lower() not in ("", "0", "false", "no")


def _select_klp_data_source():
    """
    Return the :class:`_KlpDataSource` to check the symbols with, or None if
    the ``klp_data`` bindings or ``symbols.db`` are not available, in which
    case the ELF objects are parsed.
    """
    if _klp_data_disabled():
        logging.debug("klp_data disabled by KLPBUILD_NO_KLP_DATA, parsing the ELF objects")
        return None

    try:
        import klp_data
    except ImportError:
        logging.debug("klp_data bindings not available, parsing the ELF objects")
        return None
    except Exception as e:
        # E.g. the native library of the bindings failing to load
        logging.warning("klp_data failed to load (%s). Parsing the ELF objects instead.", e)
        return None

    try:
        return _open_klp_data(klp_data)
    except FileNotFoundError as e:
        logging.warning("klp_data symbols.db not found (%s). %s to populate it. "
                        "Parsing the ELF objects instead.", e, _populate_hint())
    except Exception as e:
        # E.g. a symbols.db created by an older klp-data, which is rejected
        logging.warning("klp_data failed to initialize (%s). Parsing the ELF objects instead.", e)

    return None


@functools.cache
def _klp_data_source():
    """Resolve :func:`_select_klp_data_source` once, on the first use."""
    source = _select_klp_data_source()

    # What gets downloaded and how klp-ccp runs depend on it, so make it visible
    checker = ElfSymbolChecker if source is None else KlpDataSymbolChecker
    logging.info("Checking symbols with %s", checker.__name__)

    return source


def get_symbol_checker(cs):
    """
    Return the :class:`SymbolChecker` to use for the codestream ``cs``.

    Setting ``KLPBUILD_NO_KLP_DATA`` (see :func:`_klp_data_disabled`) forces
    :class:`ElfSymbolChecker`.
    """
    source = _klp_data_source()
    if source is None:
        return ElfSymbolChecker(cs)

    return KlpDataSymbolChecker(cs, source)


def klp_data_uncovered(cs_list):
    """
    Return the codestreams of ``cs_list`` that klp_data can't answer for,
    because they are not in ``symbols.db``. A codestream is uncovered if any of
    its archs is missing.

    Return None if klp_data is not the backend in use. Nothing is uncovered
    in this case, since the ELF objects are parsed instead.
    """
    uncovered = []
    for cs in cs_list:
        checker = get_symbol_checker(cs)
        if not isinstance(checker, KlpDataSymbolChecker):
            return None

        if not all(checker.is_covered(arch) for arch in cs.archs):
            uncovered.append(cs)

    return uncovered


def _cs_names(cs_list):
    return ", ".join(cs.full_cs_name() for cs in cs_list)


def warn_uncovered(cs_list, also_binaries=False):
    """
    Warn if the codestreams of ``cs_list`` can't be checked with klp_data.
    ``also_binaries`` tells that the kernel binaries are being downloaded, so
    there's no need to ask for them if klp_data is not in use.
    """
    if not klp_data_in_use():
        if not also_binaries:
            logging.warning("klp_data is not in use. The ELF checks need the kernel binaries: "
                            "pass --also-binaries to download them.")
        return

    uncovered = klp_data_uncovered(cs_list)
    if uncovered:
        logging.warning("%s.", _not_covered(_cs_names(uncovered)))


def require_covered(cs_list):
    """
    Raise SymbolCheckError if klp_data is the backend in use and the codestreams
    of ``cs_list`` are not all in ``symbols.db``.
    """
    uncovered = klp_data_uncovered(cs_list)
    if uncovered:
        raise SymbolCheckError(f"{_not_covered(_cs_names(uncovered))}, or {_ELF_HINT}.")


def klp_data_in_use():
    """Return whether the symbols are checked with klp_data, and not with the ELF objects."""
    return _klp_data_source() is not None


def klp_data_dir():
    """
    Return the directory symbols.db was found in when it isn't $KLP_DATA_DIR,
    but the data_dir of klp-build. Return None if it was found through
    $KLP_DATA_DIR, or if klp_data is not in use.

    Tools sharing symbols.db with klp-build, like klp-ccp, only look in
    $KLP_DATA_DIR, so they must be pointed to this directory.
    """
    source = _klp_data_source()
    return source.data_dir if source else None
