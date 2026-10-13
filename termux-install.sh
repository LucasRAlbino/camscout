#!/data/data/com.termux/files/usr/bin/bash
# Install camscout-lite on Termux: run from inside the cloned repo.
set -e
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
pkg install -y python
chmod +x "$HERE/camscout-lite"
ln -sf "$HERE/camscout-lite" "$PREFIX/bin/camscout-lite"
echo "done — run: camscout-lite"
