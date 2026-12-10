# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2021-2024 SUSE
# Author: Marcos Paulo de Souza <mpdesouza@suse.com>

import argparse
import importlib.metadata

from klpbuild.klplib.plugins import register_plugins_argparser

def add_arg_lp_name(parentparser, mandatory=True):
    parentparser.add_argument(
        "-n",
        "--name",
        type=str,
        required=mandatory,
        dest="lp_name",
        help="The livepatch name. This will be the directory name of the "
        "resulting livepatches.",
    )


def add_arg_lp_filter(parentparser, mandatory=False):
    parentparser.add_argument(
        "--filter",
        type=str,
        required=mandatory,
        dest="lp_filter",
        help=r"Filter out codestreams using a regex. Example: 15\.3u[0-9]+"
    )


def add_arg_also_binaries(parentparser):
    parentparser.add_argument(
        "--also-binaries",
        required=False,
        action="store_true",
        help="Also download the kernel binaries (vmlinux and modules), that are not"
             " needed when the symbols are checked with klp_data. Required for the ELF checks"
    )


def create_parser() -> argparse.ArgumentParser:
    parentparser = argparse.ArgumentParser(add_help=True)
    sub = parentparser.add_subparsers(dest="cmd")

    parentparser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Produce more verbose output"
    )

    parentparser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s v{importlib.metadata.version('klp-build')}"
    )

    register_plugins_argparser(sub)

    return parentparser
