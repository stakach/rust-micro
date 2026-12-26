#!/usr/bin/env bash
# The pinned image creator must build without fetching source during a boot build.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
SIMPLEBOOT_SRC_DIR="$tmp/src"
SIMPLEBOOT_BIN="$tmp/simpleboot"
SIMPLEBOOT_VENDOR_DIR="$PWD/vendor/simpleboot"
SIMPLEBOOT_RAW_BASE=https://invalid.example/simpleboot/src
curl() { echo 'unexpected Simpleboot network fetch' >&2; return 22; }

function_source=$(sed -n '/^ensure_simpleboot() {/,/^}/p' scripts/make_image.sh)
test -n "$function_source"
eval "$function_source"
tool=$(ensure_simpleboot)
test "$tool" = "$SIMPLEBOOT_BIN"
test -x "$tool"
test -s "$SIMPLEBOOT_SRC_DIR/simpleboot.c"
test -s "$SIMPLEBOOT_SRC_DIR/loader.h"
test -s "$SIMPLEBOOT_SRC_DIR/data.h"
grep -q LIBERNT_FAST_FAT_ALLOC "$SIMPLEBOOT_SRC_DIR/simpleboot.c"

cp -R "$SIMPLEBOOT_VENDOR_DIR" "$tmp/corrupt-source"
printf '\ncorrupt\n' >> "$tmp/corrupt-source/loader.h"
SIMPLEBOOT_VENDOR_DIR="$tmp/corrupt-source"
SIMPLEBOOT_BIN="$tmp/invalid-simpleboot"
if ensure_simpleboot > "$tmp/invalid-path" 2> "$tmp/invalid-error"; then
  echo 'corrupt pinned Simpleboot source was accepted' >&2
  exit 1
fi
grep -q 'failed SHA-256' "$tmp/invalid-error"
test ! -e "$SIMPLEBOOT_BIN"

# LiberNT ships on NTFS, which lists a directory in name order. The FAT volume must keep that order
# on every build host: setup takes the first of two INFs that rank equally for a device.
ordered="$tmp/ordered"
mkdir -p "$ordered/inf"
for name in Zeta.inf nete1000e.inf usbport.inf nete1000.inf hal.inf NET_NIC.inf net21x4.inf acpi.inf; do
  printf '%s' "$name" > "$ordered/inf/$name"
done
printf 'kernel kernel\n' > "$ordered/simpleboot.cfg"
python3 - "$ordered/kernel" <<'PY'
import struct
import sys

# One empty loadable segment is the least the tool accepts as an x86-64 ELF kernel.
header = b"\x7fELF\2\1\1" + bytes(9) + struct.pack(
    "<HHIQQQIHHHHHH", 2, 62, 1, 0x200000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x200000, 0x200000, 4096, 4096, 4096)
open(sys.argv[1], "wb").write((header + segment).ljust(4096, b"\0"))
PY
"$tool" -c -s 40 -b 36 "$ordered" "$tmp/ordered.img" > /dev/null
python3 - "$tmp/ordered.img" <<'PY'
import struct
import sys

image = open(sys.argv[1], "rb").read()
base = image.index(b"FAT32   ") - 0x52
sectors_per_cluster = image[base + 0x0D]
reserved, = struct.unpack_from("<H", image, base + 0x0E)
fats = image[base + 0x10]
fat_sectors, = struct.unpack_from("<I", image, base + 0x24)
root, = struct.unpack_from("<I", image, base + 0x2C)
data = base + (reserved + fats * fat_sectors) * 512


def contents(cluster):
    size, result = sectors_per_cluster * 512, b""
    while cluster < 0x0FFFFFF8:
        offset = data + (cluster - 2) * size
        result += image[offset:offset + size]
        cluster = struct.unpack_from("<I", image, base + reserved * 512 + cluster * 4)[0] & 0x0FFFFFFF
    return result


def names(cluster):
    result, long_name = [], ""
    table = contents(cluster)
    for offset in range(0, len(table), 32):
        entry = table[offset:offset + 32]
        if not entry[0]:
            break
        if entry[11] == 0x0F:
            part = (entry[1:11] + entry[14:26] + entry[28:32]).decode("utf-16-le")
            long_name = part.split("\0")[0] + long_name
        else:
            high, low = struct.unpack_from("<H4xH", entry, 20)
            result.append((long_name or entry[:11].decode().strip(), high << 16 | low))
            long_name = ""
    return result


directory = next(cluster for name, cluster in names(root) if name.lower() == "inf")
listed = [name for name, _ in names(directory) if not name.startswith(".")]
expected = ["acpi.inf", "hal.inf", "net21x4.inf", "nete1000.inf", "nete1000e.inf",
            "NET_NIC.inf", "usbport.inf", "Zeta.inf"]
if listed != expected:
    raise SystemExit(f"FAT directory order {listed} is not the NTFS order {expected}")
PY
