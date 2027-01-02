#!/bin/sh
#
# SPDX-FileCopyrightText: 2020 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only
#
# Helper script for the build process to apply entitlements

IS_INSTALL="$1"
ENTITLEMENT="$2"
SRC="$3"

if [ "$IS_INSTALL" = "true" ] ; then
    SRC="${MESON_INSTALL_DESTDIR_PREFIX}/${SRC}"
fi

# Snow Leopard's codesign cannot sign the binaries produced by this build.
# Darwin 10 is Mac OS X 10.6; keep signing enabled from Darwin 11 (10.7).
OSVER=$(uname -r)
if [ "${OSVER%%.*}" -lt 11 ]; then
    echo "Detected Mac OS X < 10.7, skipping codesign."
    exit 0
fi

codesign --entitlements "${ENTITLEMENT}" --force -s - "${SRC}"
