#!/bin/sh
set -eu

if ! command -v apt-get >/dev/null 2>&1; then
    echo "Dependency installation requires an Ubuntu/Debian environment with apt-get." >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    exec sudo -n sh "$0" "$@"
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    git \
    jq \
    libssl-dev \
    libyajl-dev \
    perl \
    pkg-config

case "$(pkg-config --modversion openssl)" in
    3.*) ;;
    *) echo "The native build requires system OpenSSL 3 development libraries." >&2; exit 1 ;;
esac

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
deps_dir="$repo_dir/build/coverity-deps"
mkdir -p "$deps_dir"

for release in \
    1.0.2u:OpenSSL_1_0_2u:e818b74be2170fbe957a07b0da4401c2b694b3b8 \
    1.1.1w:OpenSSL_1_1_1w:e04bd3433fd84e1861bf258ea37928d9845e6a86; do
    version=${release%%:*}
    revision=${release##*:}
    tag=${release#*:}
    tag=${tag%:*}
    source_dir="$deps_dir/openssl-$version-src"
    install_dir="$deps_dir/openssl-$version"

    if [ ! -d "$source_dir" ]; then
        git clone --depth 1 --branch "$tag" \
            https://github.com/openssl/openssl.git "$source_dir"
    fi
    if [ "$(git -C "$source_dir" rev-parse HEAD)" != "$revision" ]; then
        echo "Unexpected OpenSSL revision in $source_dir" >&2
        exit 1
    fi

    (
        cd "$source_dir"
        ./config --prefix="$install_dir" --openssldir="$install_dir/ssl" \
            --libdir=lib no-shared -fPIC
        make -j "${CMAKE_BUILD_PARALLEL_LEVEL:-2}"
        make install_sw
    )
done