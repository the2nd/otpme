# -*- coding: utf-8 -*-
# Copyright (C) 2014 the2nd <the2nd@otpme.org>
""" The packages of a software bundle and of a sw_mgmt install job.

One entry is a string: <name>[=<version>][@<system>].

    vim                             every system
    vim@debian                      only Debian (the ID of os-release)
    openssl=3.0.15-1~deb12u1@debian-12
                                    only Debian 12 (the system as the
                                    inventory names it, see
                                    confd.get_os_info())

A bundle keeps its entries like this, and a job carries them like this:
the node resolves the bundles into one list and signs it, and every host
takes what is meant for it. So one job serves hosts of different
systems, and what a host installs is what was signed.

The version goes to the package manager as it is (apt-get install
name=version), so it has to be the exact version.

Nothing here talks to a backend: the host runs it as well.
"""
import os
import re

try:
    if os.environ['OTPME_DEBUG_MODULE_LOADING'] == "True":
        msg = _("Loading module: {module}")
        msg = msg.format(module=__name__)
        print(msg)
except Exception:
    pass

# The name as the package manager takes it, the same as the plain
# package arguments of a job, see confd/base.py.
PACKAGE_NAME_RE = r'^[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}$'
# As the inventory reports versions, see confd/inventory.py.
PACKAGE_VERSION_RE = r'^[a-zA-Z0-9.+~:_-]{1,128}$'
# "debian" or "debian-12" (or "debian-trixie" without a version number).
SYSTEM_RE = r'^[a-z0-9][a-z0-9._-]{0,63}$'
# What a job takes in one list, see ConfJobHandler.get_list_arg().
MAX_PACKAGES = 128

def split_package(entry):
    """ Split an entry into (name, version, system). Version and system
    are None where the entry has none. """
    if not isinstance(entry, str):
        msg = _("Invalid package: {package}")
        msg = msg.format(package=entry)
        raise ValueError(msg)
    system = None
    version = None
    name = entry
    if "@" in name:
        name, system = name.split("@", 1)
        if not re.match(SYSTEM_RE, system):
            msg = _("Invalid system: {system}")
            msg = msg.format(system=system)
            raise ValueError(msg)
    if "=" in name:
        name, version = name.split("=", 1)
        if not re.match(PACKAGE_VERSION_RE, version):
            msg = _("Invalid package version: {version}")
            msg = msg.format(version=version)
            raise ValueError(msg)
    if not re.match(PACKAGE_NAME_RE, name):
        msg = _("Invalid package name: {name}")
        msg = msg.format(name=name)
        raise ValueError(msg)
    return name, version, system

def join_package(name, version=None, system=None):
    """ Build an entry. It is checked by splitting it again. """
    entry = name
    if version:
        entry = f"{entry}={version}"
    if system:
        entry = f"{entry}@{system}"
    split_package(entry)
    return entry

def get_system(os_name=None, os_version=None):
    """ The system part of an entry from --os and --os-version. With
    both the version has to be one of that system ("debian-12" of
    "debian"). """
    if os_name:
        os_name = os_name.lower()
    if os_version:
        os_version = os_version.lower()
    if os_name and os_version:
        if not os_version.startswith(f"{os_name}-"):
            msg = _("OS version {os_version} is not one of OS {os_name}.")
            msg = msg.format(os_version=os_version, os_name=os_name)
            raise ValueError(msg)
    system = os_version or os_name
    if system and not re.match(SYSTEM_RE, system):
        msg = _("Invalid system: {system}")
        msg = msg.format(system=system)
        raise ValueError(msg)
    return system

def package_key(entry):
    """ What makes two entries the same package: name and system. """
    name, _version, system = split_package(entry)
    return name, system

def merge_packages(entries):
    """ One list from the given entries, every entry once.

    Two entries of the same package for the same system with different
    versions (or one with a version and one without) say two things
    about one package, so that is refused instead of picking one. """
    merged = []
    seen = {}
    for entry in entries:
        key = package_key(entry)
        if key in seen:
            if seen[key] == entry:
                continue
            msg = _("Conflicting entries for package: {first}, {second}")
            msg = msg.format(first=seen[key], second=entry)
            raise ValueError(msg)
        seen[key] = entry
        merged.append(entry)
    if len(merged) > MAX_PACKAGES:
        msg = _("Too many packages: {count} (max {max_count})")
        msg = msg.format(count=len(merged), max_count=MAX_PACKAGES)
        raise ValueError(msg)
    return merged

def system_matches(system, os_id, os_version):
    """ Is an entry for <system> meant for a host that is <os_id>
    ("debian") in <os_version> ("debian-12")? """
    if system is None:
        return True
    if os_id and system == os_id:
        return True
    if os_version and system == os_version:
        return True
    return False

def filter_packages(entries, os_id, os_version):
    """ The packages of the given entries for this host, as the package
    manager takes them: <name> or <name>=<version>.

    Where more than one entry of a package is meant for the host, the
    one for the closest system counts: the OS version before the OS,
    the OS before every system. So a bundle can say "vim" and another
    "vim=<version>@debian-12" for the Debian 12 hosts. """
    chosen = {}
    order = []
    for entry in entries:
        name, version, system = split_package(entry)
        if not system_matches(system, os_id, os_version):
            continue
        if system is None:
            rank = 0
        elif system == os_version:
            rank = 2
        else:
            rank = 1
        if name not in chosen:
            order.append(name)
        elif chosen[name][0] >= rank:
            continue
        chosen[name] = (rank, version)
    packages = []
    for name in order:
        version = chosen[name][1]
        if version:
            packages.append(f"{name}={version}")
        else:
            packages.append(name)
    return packages
