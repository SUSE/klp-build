# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2025 SUSE
# Author: Vincenzo Mezzela <vincenzo.mezzela@suse.com>

import logging

from klpbuild.klplib.cmd import add_arg_also_binaries, add_arg_lp_filter
from klpbuild.klplib.data import download_missing_cs_data, download_cs_data, cleanup_obsolete_data, verify_all_rpms
from klpbuild.klplib.supported import get_supported_codestreams
from klpbuild.klplib.symbol_checker import warn_uncovered
from klpbuild.klplib.utils import filter_codestreams

PLUGIN_CMD = "data"

def register_argparser(subparser):
    fmt = subparser.add_parser(
        PLUGIN_CMD, help="Manage codestreams data."
    )

    add_arg_lp_filter(fmt)
    fmt.add_argument("--download", required=False, action="store_true",
                     help="Download all the missing supported codestreams data")
    fmt.add_argument("--force",action="store_true",
                     help="Re-download also codestream that are not missing")
    add_arg_also_binaries(fmt)
    fmt.add_argument("--cleanup-obsolete", required=False, action="store_true",
                     help="Cleanup the obsolete files and directories")
    fmt.add_argument("--update", required=False, action="store_true",
                     help="Do the job of --download and --cleanup-obsolete")
    fmt.add_argument("--verify-all", required=False, action="store_true",
                     help="Verify the integrity of all downloaded RPM packages")

def run(download, force, cleanup_obsolete, update, verify_all, lp_filter, also_binaries=False):
    supported_codestreams =  get_supported_codestreams()
    filtered_codestreams = filter_codestreams(lp_filter, supported_codestreams)

    if download or update:
        # Check all the requested codestreams, not only the ones that are going
        # to be downloaded: klp_data is needed for the ones that already have
        # data too. Only here, where what gets downloaded is chosen.
        warn_uncovered(filtered_codestreams, also_binaries)
        if force:
            download_cs_data(filtered_codestreams, also_binaries)
        else:
            download_missing_cs_data(filtered_codestreams, also_binaries)
    if cleanup_obsolete or update:
        cleanup_obsolete_data(supported_codestreams)
    if verify_all:
        verify_all_rpms()
    if not (download or cleanup_obsolete or update or verify_all):
        logging.error("Use --download, --cleanup-obsolete, --update or --verify-all for this command")
