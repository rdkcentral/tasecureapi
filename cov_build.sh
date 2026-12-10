#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build_root="$repo_dir/reference/cmake-build-coverity"
export LC_ALL=C

case "$(pkg-config --modversion openssl)" in
    3.*) ;;
    *) echo "Run build_dependencies.sh with system OpenSSL 3 development libraries." >&2; exit 1 ;;
esac

set --
for version in 3 1.1.1w 1.0.2u; do
    if [ "$version" = 3 ]; then
        openssl_include="$(pkg-config --variable=includedir openssl)"
        openssl_lib="$(pkg-config --variable=libdir openssl)"
        library_suffix=so
    else
        openssl_root="$repo_dir/build/coverity-deps/openssl-$version"
        openssl_include="$openssl_root/include"
        openssl_lib="$openssl_root/lib"
        library_suffix=a
    fi

    for dependency in "$openssl_include/openssl/ssl.h" \
        "$openssl_lib/libcrypto.$library_suffix" "$openssl_lib/libssl.$library_suffix"; do
        if [ ! -f "$dependency" ]; then
            echo "Missing $dependency; run build_dependencies.sh first." >&2
            exit 1
        fi
    done

    for svp in OFF ON; do
        build_dir="$build_root/openssl-$version/svp-$svp"
        set -- "$@" "$build_dir/compile_commands.json"
        printf '\nBuilding OpenSSL %s with SVP %s\n' "$version" "$svp"

        cmake -S "$repo_dir/reference" -B "$build_dir" \
            -G "Unix Makefiles" \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DCMAKE_C_FLAGS="${CFLAGS:-} -Wno-error=stringop-truncation -Wno-error=maybe-uninitialized" \
            -DCMAKE_CXX_FLAGS="${CXXFLAGS:-} -Wno-error=maybe-uninitialized -Wno-error=format-truncation" \
            -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
            -DOPENSSL_INCLUDE_DIR="$openssl_include" \
            -DOPENSSL_CRYPTO_LIBRARY="$openssl_lib/libcrypto.$library_suffix" \
            -DOPENSSL_SSL_LIBRARY="$openssl_lib/libssl.$library_suffix" \
            -DBUILD_TESTS=ON \
            -DBUILD_DOC=OFF \
            -DENABLE_SOC_KEY_TESTS=1 \
            -DENABLE_SVP="$svp" \
            -U 'ENABLE_CLANG_TIDY*'

        cmake --build "$build_dir" --clean-first \
            --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
    done
done

git -c safe.directory="$repo_dir" -C "$repo_dir" ls-files -- '*.c' '*.cc' '*.cpp' '*.cxx' \
    > "$build_root/tracked-sources.txt"
sort -u "$build_root/tracked-sources.txt" -o "$build_root/tracked-sources.txt"
jq -r --arg prefix "$repo_dir/" \
    '.[].file | select(startswith($prefix)) | ltrimstr($prefix)' \
    "$@" \
    > "$build_root/compiled-sources.txt"
sort -u "$build_root/compiled-sources.txt" -o "$build_root/compiled-sources.txt"
comm -23 "$build_root/tracked-sources.txt" "$build_root/compiled-sources.txt" \
    > "$build_root/uncompiled-sources.txt"
if [ -s "$build_root/uncompiled-sources.txt" ]; then
    echo "Tracked C/C++ files missing from the native build:" >&2
    cat "$build_root/uncompiled-sources.txt" >&2
    exit 1
fi
echo "All tracked C/C++ source files are listed in the native compilation databases."