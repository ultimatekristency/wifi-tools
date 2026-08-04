#!/usr/bin/env bash
#
# Clone the external upstream repos that are gitignored by this project.
# Fire-and-forget: safe to run anytime; already-cloned dirs are left alone.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

clone() { # <dir> <url> <commit>
    local dir="$1" url="$2" commit="${3:-}"
    local dest="$ROOT_DIR/$dir"
    if [ -d "$dest/.git" ]; then
        echo "skip  $dir (already present)"
        return
    fi
    echo "clone $dir"
    git clone --quiet "$url" "$dest"
    if [ -n "$commit" ]; then
        git -C "$dest" checkout --quiet "$commit"
        echo "  pinned $dir @ $commit"
    fi
}

clone WiPy                https://github.com/wifiphisher/WiPy                792d84600fe46fda8bc7b882f505548db6586810
clone wifiphisher         https://github.com/wifiphisher/wifiphisher         4ae336518bf29eed13d3b09f2ee6a16e7973c997
clone roguehostapd        https://github.com/wifiphisher/roguehostapd        381b373b4b3394d916e8c7a19b10d6c3c491bd13
clone extra-phishing-pages https://github.com/wifiphisher/extra-phishing-pages 1ef830cbae01b8212ab88745195664a1e3a29f34

echo "done."