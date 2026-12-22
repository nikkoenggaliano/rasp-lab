#!/usr/bin/env bash
# build-hidden-dex.sh <slug> <flag> <out-assets-dir>
#
# Compile the hidden Vault class with the given flag baked in, dex it, and
# encrypt it with the evidence-bound scheme the native core uses:
#
#   key = SHA256(salt || LE64(gate))     gate == 0 means "detectors clean"
#   ks  = SHA256(key || LE32(block))
#   ct  = dex XOR ks
#   tag = SHA256(key || dex)[0:8]
#
# salt = SHA256("rasplab/<slug>/dex")[:16] - the same constant the app's
# native.cpp carries as kDexSalt.
set -e
source "$(dirname "$0")/env.sh"
SLUG="$1"; FLAG="$2"; OUT="$3"
LAB="$LAB_ROOT"
WORK="$LAB/hidden-dex/build/$SLUG"
rm -rf "$WORK"; mkdir -p "$WORK/classes" "$WORK/src/id/nikko/rasplab/hidden" "$OUT"

python3 - "$LAB/hidden-dex/Vault.java.tmpl" "$WORK/src/id/nikko/rasplab/hidden/Vault.java" "$FLAG" <<'PY'
import struct, sys
tmpl, out, flag = sys.argv[1], sys.argv[2], sys.argv[3]
pad = flag + ' ' * ((-len(flag)) % 4)
parts = ', '.join('0x%08x' % struct.unpack('>I', pad[i:i+4].encode())[0] for i in range(0, len(pad), 4))
src = open(tmpl).read().replace('@@PARTS@@', parts)
open(out, 'w').write(src)
print('baked flag (%d chars, padded to %d)' % (len(flag), len(pad)))
PY

"$JAVA_HOME/bin/javac" -source 8 -target 8 -nowarn \
  -bootclasspath "$ANDROID_HOME/platforms/android-35/android.jar" \
  -d "$WORK/classes" $(find "$WORK/src" -name '*.java') 2>&1 | grep -v 'bootstrap class path' || true

"$ANDROID_HOME/build-tools/35.0.0/d8" --release --min-api 26 --output "$WORK" \
  $(find "$WORK/classes" -name '*.class')

python3 - "$WORK/classes.dex" "$OUT/payload.bin" "$SLUG" <<'PY'
import hashlib, struct, sys
dex_path, out_path, slug = sys.argv[1], sys.argv[2], sys.argv[3]
pt = open(dex_path, 'rb').read()
salt = hashlib.sha256(('rasplab/' + slug + '/dex').encode()).digest()[:16]
key = hashlib.sha256(salt + struct.pack('<Q', 0)).digest()
ks = b''; i = 0
while len(ks) < len(pt):
    ks += hashlib.sha256(key + struct.pack('<I', i)).digest(); i += 1
ct = bytes(a ^ b for a, b in zip(pt, ks[:len(pt)]))
tag = hashlib.sha256(key + pt).digest()[:8]
open(out_path, 'wb').write(tag + ct)
print('%s: dex %dB -> payload.bin %dB' % (slug, len(pt), 8 + len(ct)))
print('  kDexSalt[16] = { %s };' % ', '.join('0x%02x' % b for b in salt))
PY
