#!/usr/bin/env bash
# Lullwire Relay — Copyright (C) 2026 Valentyn Rukhaylo (ALTRU.dev)
# SPDX-License-Identifier: AGPL-3.0-or-later
# Retakes every screenshot in this folder from the app in web/, on a throwaway relay.
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$T"' EXIT
go build -o "$T/relay" ./cmd/lullwire-relay
cp -r web "$T/web"; sed -i "s/^const RELEASE_KEY = '[^']*'/const RELEASE_KEY = ''/" "$T/web/sw.js" # so edited code can be photographed before it is signed
"$T/relay" -addr "localhost:${PORT:-8166}" -data "$T/data" -web "$T/web" >"$T/log" 2>&1 &
sleep 1
BASE="http://localhost:${PORT:-8166}/index.html" python3 docs/screenshots/shoot.py
