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
cmake -S "$root" -B "$build" -DCMAKE_BUILD_TYPE=Release -DDEMOS_BUILD_LEDGER=ON
cmake --build "$build" --target demos-ledger-worker --parallel
mkdir -p "$output"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
name="p2party-ledger-worker-linux-$(uname -m)"
install -m 755 "$build/ledger/demos-ledger-worker" "$stage/demos-ledger-worker"
install -m 644 "$root/LICENSE" "$stage/LICENSE"
{
  echo "source https://github.com/p2party/libdemos"
  echo "revision $(git -C "$root" rev-parse HEAD)"
  echo "libsodium $sodium"
  echo "platform Linux $(uname -m)"
  echo "rules $("$stage/demos-ledger-worker" --rules)"
  echo "openssl $(openssl version)"
  echo "linked libraries"
  ldd "$stage/demos-ledger-worker" | sed -E 's/ \(0x[0-9a-fA-F]+\)//g'
} > "$stage/BUILDINFO"
(
  cd "$stage"
  sha256sum demos-ledger-worker BUILDINFO LICENSE > SHA256SUMS
  sha256sum --check SHA256SUMS
  tar --sort=name --owner=0 --group=0 --numeric-owner \
      --mtime="@$(git -C "$root" show -s --format=%ct HEAD)" \
      -cf - BUILDINFO LICENSE SHA256SUMS demos-ledger-worker | gzip -n > "$output/$name.tar.gz"
)
(cd "$output" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
