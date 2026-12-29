#!/usr/bin/env bash
set -euo pipefail

# Export global symbols to the file.
# The file is later used by the UNEXPORTED_SYMBOLS_FILE to hide the symbols

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null && pwd )"
LIBS_DIR="$( realpath "${SCRIPT_DIR}/../../vendor/libs" )"

for platform in iphoneos iphonesimulator macos; do
    xcrun nm -arch all -gUj "${LIBS_DIR}/${platform}/lib/libcrypto.a" 2>/dev/null \
        | grep "^_" \
        | LC_ALL=C sort -u \
        > "${LIBS_DIR}/${platform}/symbols"
done
