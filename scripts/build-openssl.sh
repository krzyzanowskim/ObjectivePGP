#!/usr/bin/env bash
set -euo pipefail

VER="3.5.10"
SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." >/dev/null && pwd)"
WORK="/tmp/objectivepgp-openssl-${VER}"
SRC="${WORK}/openssl-${VER}"
TARBALL="${WORK}/openssl-${VER}.tar.gz"

export PATH="/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"

VENDORED_OK=1
for LIB in "${ROOT_DIR}/vendor/libs/macos/lib/libcrypto.a" "${ROOT_DIR}/vendor/libs/iphoneos/lib/libcrypto.a" "${ROOT_DIR}/vendor/libs/iphonesimulator/lib/libcrypto.a"; do
    if [ ! -f "${LIB}" ] || ! grep -qaF "OpenSSL ${VER}" "${LIB}"; then
        VENDORED_OK=0
        break
    fi
done
if [ "${FORCE_OPENSSL_REBUILD:-0}" != "1" ] && [ "${VENDORED_OK}" = "1" ]; then
    echo "OpenSSL ${VER} already vendored (set FORCE_OPENSSL_REBUILD=1 to rebuild)."
    exit 0
fi

mkdir -p "${WORK}"
if [ ! -f "${TARBALL}" ]; then
    curl -fL --retry 3 -o "${TARBALL}" "https://github.com/openssl/openssl/releases/download/openssl-${VER}/openssl-${VER}.tar.gz"
fi
ACTUAL_SHA="$(shasum -a 256 "${TARBALL}" | awk '{print $1}')"
if [ "${ACTUAL_SHA}" != "${SHA256}" ]; then
    echo "SHA-256 mismatch for ${TARBALL}: ${ACTUAL_SHA}" >&2
    exit 1
fi
if [ ! -d "${SRC}" ] || [ ! -f "${WORK}/.extracted-sha256" ] || [ "$(cat "${WORK}/.extracted-sha256")" != "${SHA256}" ]; then
    rm -rf "${SRC}"
    tar xzf "${TARBALL}" -C "${WORK}"
    printf '%s' "${SHA256}" > "${WORK}/.extracted-sha256"
fi

COMMON_OPTS=(no-shared no-fips no-tests no-docs no-autoload-config no-module no-apps "--openssldir=/etc/objectivepgp-openssl")

build_slice() {
    local slice="$1" target="$2" minflag="$3"
    local builddir="${WORK}/build/${slice}"
    local destdir="${WORK}/stage/${slice}"
    if [ -f "${destdir}/lib/libcrypto.a" ] && [ "${FORCE_OPENSSL_REBUILD:-0}" != "1" ] && [ "${FORCE_OPENSSL_SLICE_REBUILD:-0}" != "1" ]; then
        echo "Slice ${slice} already staged."
        return 0
    fi
    rm -rf "${builddir}" "${destdir}"
    mkdir -p "${builddir}" "${destdir}"
    cd "${builddir}"
    perl "${SRC}/Configure" "${target}" "${COMMON_OPTS[@]}" "--prefix=${destdir}" "${minflag}" > configure.log 2>&1 || { tail -40 configure.log; exit 1; }
    make ENGINESDIR=/etc/objectivepgp-openssl/engines MODULESDIR=/etc/objectivepgp-openssl/modules -j"$(sysctl -n hw.ncpu)" > build.log 2>&1 || { tail -60 build.log; exit 1; }
    make install_sw > install.log 2>&1 || { tail -40 install.log; exit 1; }
}

build_slice "mac-arm64" "darwin64-arm64-cc" "-mmacosx-version-min=12.0"
build_slice "mac-x86_64" "darwin64-x86_64-cc" "-mmacosx-version-min=12.0"
build_slice "ios-arm64" "ios64-xcrun" "-miphoneos-version-min=15.0"
build_slice "sim-arm64" "iossimulator-arm64-xcrun" "-mios-simulator-version-min=15.0"
build_slice "sim-x86_64" "iossimulator-x86_64-xcrun" "-mios-simulator-version-min=15.0"

STAGE="${WORK}/stage"
lipo -create "${STAGE}/mac-arm64/lib/libcrypto.a" "${STAGE}/mac-x86_64/lib/libcrypto.a" -output "${ROOT_DIR}/vendor/libs/macos/lib/libcrypto.a"
cp "${STAGE}/ios-arm64/lib/libcrypto.a" "${ROOT_DIR}/vendor/libs/iphoneos/lib/libcrypto.a"
lipo -create "${STAGE}/sim-arm64/lib/libcrypto.a" "${STAGE}/sim-x86_64/lib/libcrypto.a" -output "${ROOT_DIR}/vendor/libs/iphonesimulator/lib/libcrypto.a"

for platform in macos iphoneos iphonesimulator; do
    rm -rf "${ROOT_DIR}/vendor/libs/${platform}/include/openssl"
    case "${platform}" in
        macos) hdrsrc="${STAGE}/mac-arm64/include/openssl" ;;
        iphoneos) hdrsrc="${STAGE}/ios-arm64/include/openssl" ;;
        iphonesimulator) hdrsrc="${STAGE}/sim-arm64/include/openssl" ;;
    esac
    cp -R "${hdrsrc}" "${ROOT_DIR}/vendor/libs/${platform}/include/openssl"
    rm -f "${ROOT_DIR}/vendor/libs/${platform}/lib/libssl.a"
done

cd "${ROOT_DIR}"
bash "${ROOT_DIR}/vendor/libs/export-symbols.sh"


lipo "${ROOT_DIR}/vendor/libs/macos/lib/libcrypto.a" -verify_arch arm64
lipo "${ROOT_DIR}/vendor/libs/macos/lib/libcrypto.a" -verify_arch x86_64
lipo "${ROOT_DIR}/vendor/libs/iphoneos/lib/libcrypto.a" -verify_arch arm64
lipo "${ROOT_DIR}/vendor/libs/iphonesimulator/lib/libcrypto.a" -verify_arch arm64
lipo "${ROOT_DIR}/vendor/libs/iphonesimulator/lib/libcrypto.a" -verify_arch x86_64

echo "OpenSSL ${VER} vendored successfully."
