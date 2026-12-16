#!/bin/sh
# Unpacks yrs from crates.io into yrs-patched/ and applies yrs.patch, which keeps map
# entries in insertion order so the as-json route writes keys in the order yjs does, and
# writes the keys of plain objects in sorted order so a doc encodes to the same bytes at each load.
# Cargo.toml points yrs at that folder, so run this once before building the workspace.
# A second run leaves an already patched folder alone.
set -eu
cd "$(dirname "$0")"

VERSION=0.19.2
SHA256=a8ca5126331b9a5ef5bb10f3f1c3d01b05f298d348c66f8fb15497d83ee73176
DIR=yrs-patched
STAMP="yrs $VERSION, yrs.patch $(cksum < yrs.patch)"

if [ -f "$DIR/.patched" ] && [ "$(cat "$DIR/.patched")" = "$STAMP" ]; then
    exit 0
fi

rm -rf "${DIR:?}" "${DIR:?}.crate"
curl -sSfL -o "$DIR.crate" "https://static.crates.io/crates/yrs/yrs-$VERSION.crate"
if command -v sha256sum > /dev/null; then sum=sha256sum; else sum="shasum -a 256"; fi
echo "$SHA256  $DIR.crate" | $sum -c - > /dev/null || {
    echo "patch-yrs.sh: checksum mismatch for yrs-$VERSION.crate" >&2
    rm -f "$DIR.crate"
    exit 1
}
mkdir "$DIR"
tar -xzf "$DIR.crate" -C "$DIR" --strip-components=1
rm "$DIR.crate"
patch -p1 -F 0 --batch --quiet -d "$DIR" < yrs.patch || {
    echo "patch-yrs.sh: yrs.patch does not apply to yrs $VERSION" >&2
    rm -rf "${DIR:?}"
    exit 1
}
echo "$STAMP" > "$DIR/.patched"
