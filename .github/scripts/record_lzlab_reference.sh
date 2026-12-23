#!/usr/bin/env bash
# Packs the reference archives of a new LZLab version. Existing ones are never overwritten.
#
# Usage: record_lzlab_reference.sh <lzlab program> <version> <reference_backup file>
# `cargo run -p db2worm-archiver --example reference_backup -- <file>` writes the backup file.
set -euo pipefail

LZLAB="$1"
VERSION="$2"
SOURCE="$3"
PASSWORD="DB2WORM Referenz 2026 äöü"
OUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/crates/db2worm-archiver/reference/${VERSION}"

"${LZLAB}" --version | grep -q "^lzlab ${VERSION} "
mkdir "${OUT}"
SHA256="$(sha256sum "${SOURCE}" | cut -d' ' -f1)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf "${SCRATCH}"' EXIT

pack() {
  local name="$1" profile="$2" codec="$3"
  shift 3
  printf '%s' "${PASSWORD}" | "${LZLAB}" pack-verified "$@" -- "${profile}" "${codec}" 2 \
    "${SOURCE}" "${OUT}/${name}.lzl" "${SCRATCH}/${name}.lzr" 32 "${SHA256}" >/dev/null
}

pack compact compact 2
pack plain plain fast1
pack hybrid hybrid 2
pack utf16 utf16 2
pack lz4 compact lz4
pack encrypted compact 2 --passphrase-stdin --cipher aes-256-gcm
pack xchacha20 compact 2 --passphrase-stdin --cipher xchacha20-poly1305
