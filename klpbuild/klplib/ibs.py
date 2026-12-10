# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2021-2025 SUSE
# Author: Marcos Paulo de Souza <mpdesouza@suse.com>

import concurrent.futures
import dataclasses
from itertools import repeat
import logging
import os
import re
import shutil
import subprocess
import time
from operator import itemgetter
from pathlib import Path

import requests
from lxml import etree
from natsort import natsorted
from osctiny import Osc

from klpbuild.klplib.codestream import Codestream
from klpbuild.klplib.config import get_workers
from klpbuild.klplib.symbol_checker import get_symbol_checker
from klpbuild.klplib.utils import ARCH, ARCHS, get_all_symbols_from_object, get_datadir

logging.getLogger("osctiny").setLevel(logging.WARNING)

# The devel packages: kernel-(default|rt)-devel, kernel-(default|rt)-livepatch-devel
# and kernel-default-kgraft-devel.
DEVEL_RPM_REGEX = re.compile(r"kernel-(default|rt)-((livepatch|kgraft)-)?devel-")


# Dataclass for storing rpm related data
@dataclasses.dataclass
class RPMData:
    index: int
    osc: Osc
    cs: Codestream
    prj: str
    repo: str
    arch: str
    pkg: str
    rpm: str
    dest: Path


def convert_prj_to_cs(prj, prefix):
    return prj.replace(f"{prefix}-", "").replace("_", ".")


def convert_cs_to_prj(cs, prefix):
    return prefix + "-" + cs.full_cs_name().replace(".", "_")


def do_work(func, args: list[RPMData]):
    if len(args) == 0:
        return

    workers = get_workers("ibs_workers")
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        results = executor.map(func, args, repeat(len(args)))
        for result in results:
            if result:
                logging.error(result)


# We can try delete a project that was removed, so don't bother with errors
def delete_built_rpms(cs, lp_name):
    try:
        for arch in ARCHS:
            shutil.rmtree(Path(cs.get_ccp_dir(lp_name), arch, "rpm"), ignore_errors=True)
    except KeyError:
        pass


def prj_prefix(lp_name, osc):
    return f"home:{osc.username}:{lp_name}-klp"


# The projects has different format: 12_5u5 instead of 12.5u5
def get_projects(osc, lp_name, lp_filter):
    prjs = []
    prefix = prj_prefix(lp_name, osc)

    projects = osc.search.project(f"starts-with(@name, '{prefix}')")

    for prj in projects.findall("project"):
        prj_name = prj.get("name")
        cs = convert_prj_to_cs(prj_name, prefix)

        if lp_filter and not re.match(lp_filter, cs):
            continue

        prjs.append(prj)

    return prjs


def get_project_names(osc, lp_name, lp_filter):
    names = []
    i = 1
    for result in get_projects(osc, lp_name, lp_filter):
        names.append((i, result.get("name")))
        i += 1

    return natsorted(names, key=itemgetter(1))


def get_cs_packages(cs_list, dest, also_binaries=False):
    """
    Return the list of the kernel rpms to download for cs_list.

    The devel packages are always returned. The base kernel package, which
    contains vmlinux and the modules, is only returned if also_binaries is
    set, since it's not needed when the klp_data symbol backend is used.
    """
    rpms = []
    i = 1

    osc = Osc(url="https://api.suse.de")

    logging.info("Getting list of files...")
    for cs in cs_list:
        for arch in cs.archs:
            ret = osc.build.get_binary_list(cs.get_project_name(),
                                            cs.get_repo(), arch,
                                            cs.get_package_name())

            # The packages that we search for are:
            # kernel-(default|rt)
            # kernel-(default|rt)-devel
            # kernel-(default|rt)-livepatch-devel (for SLE15+)
            # kernel-default-kgraft (for SLE12)
            # kernel-default-kgraft-devel (for SLE12)
            pkg_regex = (
                r"(kernel-(default|rt)"
                r"-((livepatch|kgraft)?-?devel)?"
                r"-?[\d.-]+"
                rf"\.{re.escape(arch)}\.rpm)"
            )

            for file in re.findall(pkg_regex, str(etree.tostring(ret))):
                # FIXME: adjust the regex to only deal with strings
                if isinstance(file, str):
                    rpm = file
                else:
                    rpm = file[0]

                if not also_binaries and not DEVEL_RPM_REGEX.match(rpm):
                    continue

                rpms.append(RPMData(i, osc, cs, cs.get_project_name(),
                                    cs.get_repo(), arch, cs.get_package_name(),
                                    rpm, dest))
                i += 1

    return rpms


def find_missing_symbols(cs, arch, lp_mod_path):
    # Get list of UNDEFINED symbols from the livepatch module
    lp_und_symbols = get_all_symbols_from_object(lp_mod_path, False)

    # Find all UNDEFINED symbols that exists in the livepatch module that
    # aren't defined in the vmlinux
    return get_symbol_checker(cs).missing_in_vmlinux(arch, lp_und_symbols)


def validate_livepatch_module(cs, arch, rpm_dir, rpm):
    fdest = Path(rpm_dir, rpm)
    # Extract the livepatch module for later inspection
    subprocess.check_output(f"rpm2cpio {fdest} | cpio --quiet -uidm",
                            shell=True, cwd=rpm_dir)

    # There should be only one .ko file extracted
    lp_mod_path = sorted(rpm_dir.glob("**/*.ko"))[0]

    funcs = find_missing_symbols(cs, arch, lp_mod_path)
    if funcs:
        logging.warning('%s:%s Undefined functions: %s', cs.full_cs_name(), arch, " ".join(funcs))

    shutil.rmtree(Path(rpm_dir, "lib"), ignore_errors=True)


def verify_rpm(rpm_path):
    ret = subprocess.run(["rpm", "-K", "--nosignature", str(rpm_path)],
                            capture_output=True, text=True, check=False)
    if ret.returncode != 0:
        logging.error("RPM verification failed for %s", rpm_path)
        return False
    logging.debug("RPM verification passed for %s", rpm_path)
    return True


def download_binary_rpms(data: RPMData, total: int):

    rpm_path = data.dest / data.rpm

    if rpm_path.exists():
        if not verify_rpm(rpm_path):
            rpm_path.unlink(missing_ok=True)
        else:
            logging.info("(%d/%d) %s %s: already downloaded. skipping",
                         data.index, total, data.cs.full_cs_name(), data.rpm)
            return

    max_tries = 3
    for tries in range(1, max_tries + 1):
        try:
            data.osc.build.download_binary(data.prj, data.repo,
                                           data.arch, data.pkg, data.rpm,
                                           data.dest)
            if not verify_rpm(rpm_path):
                rpm_path.unlink(missing_ok=True)
                raise RuntimeError(f"RPM verification failed: {data.rpm}")

            logging.info("(%d/%d) %s %s: ok", data.index, total,
                         data.cs.full_cs_name(), data.rpm)
            return
        except OSError as e:
            if tries < max_tries:
                logging.info("(%d/%d) %s %s: download failed (attempt %d/%d), retrying in 2s...",
                                data.index, total, data.cs.full_cs_name(), data.rpm, tries, max_tries)
                time.sleep(2)
            else:
                raise RuntimeError(f"download error on {data.cs.get_project_name()}: {data.rpm}") from e


def download_and_extract(data, total):
    # Try to download and extract at least twice if any problems arise
    tries = 2
    while tries > 0:
        download_binary_rpms(data, total)
        try:
            extract_rpms(data, total)
            # All good, stop the loop
            break
        except subprocess.CalledProcessError:
            # There was an issue when extracting the RPMs, probably because it's broken
            # Remove the downloaded RPMs and try again
            tries = tries - 1
            logging.info("Problem to extract %s. Downloading it again", data.rpm)
            Path(data.dest, data.rpm).unlink()

    if tries == 0:
        raise RuntimeError(f"Failed to extract {data.rpm}. Aborting")


def delete_project(osc, i, total, prj, verbose=True):
    try:
        ret = osc.projects.delete(prj, force=True)
        if not isinstance(ret, bool):
            logging.error(etree.tostring(ret))
            raise ValueError(prj)
    except requests.exceptions.HTTPError as e:
        # project not found, no problem
        if e.response.status_code == 404:
            pass

    if verbose:
        logging.info("(%d/%d) %s deleted", i, total, prj)


def delete_projects(osc, prjs, verbose=True):
    total = len(prjs)
    for i, prj in prjs:
        delete_project(osc, i, total, prj, verbose)


def extract_rpms(data: RPMData, total: int):
    # We don't need to extract the -extra packages for non x86_64 archs.
    # These packages are only needed to be uploaded to the kgr-test
    # repos, since they aren't published, but we need them for testing.
    if data.arch != "x86_64" and "-extra" in data.rpm:
        return

    path_dest = get_datadir(data.arch)
    path_dest.mkdir(exist_ok=True, parents=True)

    rpm_file = data.dest/data.rpm
    cmd = f"rpm2cpio {rpm_file} | cpio --quiet -uidm"
    subprocess.check_output(cmd, shell=True, stderr=None, cwd=path_dest)

    logging.info("(%d/%d) extracted %s %s: ok", data.index, total,
                 data.cs.full_cs_name(), data.rpm)


def download_cs_rpms(cs_list, also_binaries=False):
    dest = get_datadir()/"kernel-rpms"
    dest.mkdir(exist_ok=True, parents=True)

    rpms = get_cs_packages(cs_list, dest, also_binaries)

    logging.info("Downloading %s rpms...", len(rpms))
    do_work(download_and_extract, rpms)

    # Create a list of paths pointing to lib/modules for each downloaded
    # codestream
    for cs in cs_list:
        # Use the SLE .config. It's in the base kernel package, so it's not
        # available if only the devel packages were downloaded. In this case,
        # keep the one shipped in the devel package.
        boot_config = Path(cs.get_boot_dir(), cs.get_boot_filename("config"))
        if boot_config.is_file():
            shutil.copy(boot_config, Path(cs.get_obj_dir(), ".config"))

        # Recreate the build link to enable us to test the generated LP
        mod_path = cs.get_kernel_build_path(ARCH)
        mod_path.unlink(missing_ok=True)
        mod_path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(cs.get_obj_dir(), mod_path)

    # Create symlink from lib to usr/lib so we can use virtme on the
    # extracted kernels. The lib directory only exists if the base kernel
    # package was extracted.
    lib = get_datadir()/ARCH/"lib"
    usr_lib = get_datadir()/ARCH/"usr"/"lib"
    if lib.exists() and not usr_lib.exists():
        usr_lib.symlink_to(lib)

    if also_binaries:
        logging.info("Finished extract vmlinux and modules...")
    else:
        logging.info("Finished extract the devel packages...")
