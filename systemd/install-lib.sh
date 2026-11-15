#!/bin/sh
# Release-Kopie von Sentinel nach <wurzel>/usr/lib/sentinel (A-02): root-eigen, fuer group/other nicht
# schreibbar, vorkompiliert (root schreibt zur Laufzeit keinen __pycache__). Die vorige Kopie bleibt als
# usr/lib/sentinel.prev liegen (ein Rueckweg; die davor wird dabei ersetzt).  Aufruf: sh install-lib.sh [wurzel]
set -e
R=${1:-/}
SRC=$(cd "$(dirname "$0")/.." && pwd)
L="$R/usr/lib"
mkdir -p "$L"
rm -rf "$L/sentinel.new"
mkdir "$L/sentinel.new"
cp -R "$SRC/sentinel" "$L/sentinel.new/sentinel"
find "$L/sentinel.new" -name __pycache__ -prune -exec rm -rf {} +
rev=$(git -c safe.directory="$SRC" -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo unbekannt)
if [ -n "$(git -c safe.directory="$SRC" -C "$SRC" status --porcelain -- sentinel 2>/dev/null | head -1)" ]; then
    rev="$rev+dirty"
fi
echo "$rev" > "$L/sentinel.new/REVISION"
python3 -I -m compileall -q "$L/sentinel.new/sentinel" >/dev/null
if [ "$(id -u)" = 0 ]; then
    chown -R root:root "$L/sentinel.new"
fi
chmod -R u+rwX,go+rX,go-w "$L/sentinel.new"
rm -rf "$L/sentinel.prev"
if [ -d "$L/sentinel" ]; then
    mv "$L/sentinel" "$L/sentinel.prev"
fi
mv "$L/sentinel.new" "$L/sentinel"
echo "Release-Kopie: $L/sentinel ($rev)"
