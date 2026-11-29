#!/usr/bin/env bash
# Make a Linux package from a clean checkout of the pinned sources.
set -euo pipefail
if [[ $# -ne 2 || $(uname -s) != Linux ]]; then
  echo "Usage on Linux: ledger/build-linux-worker.sh BUILD_DIRECTORY OUTPUT_DIRECTORY" >&2
  exit 2
fi
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
build=$(realpath -m -- "$1")
output=$(realpath -m -- "$2")
sodium=$(git -C "$root" rev-parse HEAD:libsodium)
if [[ $(git -C "$root/libsodium" rev-parse HEAD) != "$sodium" ]] ||
   ! git -C "$root" diff --quiet HEAD -- ||
   ! git -C "$root/libsodium" diff --quiet HEAD --; then
  echo "The worker package requires a clean checkout and the pinned libsodium revision." >&2
  exit 1
fi
# The production host can have an older libcrypto than the release runner.
# Build the PQ provider into this executable and require an ELF without a loader.
mkdir -p "$build/portable"
ssl="$build/portable/openssl-3.5.9"
archive="$build/portable/openssl-3.5.9.tar.gz"
curl --fail --location --retry 3 --output "$archive" https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz
printf '%s  %s\n' 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a "$archive" | sha256sum --check
tar -xf "$archive" -C "$build/portable"
(cd "$ssl"
 ./Configure linux-x86_64 no-shared no-tests no-module no-dso no-engine no-ssl no-legacy no-sock no-async
 make -j4 build_generated
 make -j4 libcrypto.a)
cmake -S "$root" -B "$build/portable/worker" -DCMAKE_BUILD_TYPE=Release -DDEMOS_BUILD_LEDGER=ON -DBUILD_TESTING=OFF \
  -DOPENSSL_USE_STATIC_LIBS=TRUE -DOPENSSL_CRYPTO_LIBRARY="$ssl/libcrypto.a" -DOPENSSL_INCLUDE_DIR="$ssl/include" \
  -DCMAKE_EXE_LINKER_FLAGS="-static -no-pie"
cmake --build "$build/portable/worker" --target demos-ledger-worker --parallel 4
worker="$build/portable/worker/ledger/demos-ledger-worker"
if readelf -l "$worker" | grep -q INTERP || readelf -d "$worker" | grep -q NEEDED; then
  echo "Portable worker still depends on host libraries" >&2
  exit 1
fi
rules=$("$worker" --rules)
python3 "$root/ledger/test/worker_test.py" "$worker" "$root/ledger/vectors/v2.json" "$rules"
mkdir -p "$output"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
name="p2party-ledger-worker-linux-$(uname -m)"
install -m 755 "$worker" "$stage/demos-ledger-worker"
install -m 644 "$root/LICENSE" "$stage/LICENSE"
install -m 644 "$ssl/LICENSE.txt" "$stage/LICENSE.openssl"
install -m 644 "$root/libsodium/LICENSE" "$stage/LICENSE.libsodium"
{
  echo "source https://github.com/p2party/libdemos"
  echo "revision $(git -C "$root" rev-parse HEAD)"
  echo "libsodium $sodium"
  echo "platform Linux $(uname -m)"
  echo "rules $("$stage/demos-ledger-worker" --rules)"
  echo "openssl OpenSSL 3.5.9, compiled into the executable"
  echo "openssl_source https://github.com/openssl/openssl/releases/tag/openssl-3.5.9"
  echo "openssl_archive_sha256 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a"
  echo "linkage static, no ELF interpreter or dynamic dependencies"
} > "$stage/BUILDINFO"
(
  cd "$stage"
  sha256sum demos-ledger-worker BUILDINFO LICENSE LICENSE.openssl LICENSE.libsodium > SHA256SUMS
  sha256sum --check SHA256SUMS
  tar --sort=name --owner=0 --group=0 --numeric-owner \
      --mtime="@$(git -C "$root" show -s --format=%ct HEAD)" \
      -cf - BUILDINFO LICENSE LICENSE.openssl LICENSE.libsodium SHA256SUMS demos-ledger-worker | gzip -n > "$output/$name.tar.gz"
)
(cd "$output" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
