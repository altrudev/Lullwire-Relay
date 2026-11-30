#!/usr/bin/env bash
# Lullwire Relay — Copyright (C) 2026 Valentyn Rukhaylo (ALTRU.dev)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Rebuild web/vendor/mlkem.js (ML-KEM-768 for the web app) from pinned, checked
# npm packages. Needs node + npm and network access; the app itself never
# fetches anything. Output must match the checksum in LICENSES.md.
set -euo pipefail
cd "$(dirname "$0")/.."
PQ=0.7.1 ESB=0.28.2
WANT='sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q=='
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
( cd "$T"
  npm pack "@noble/post-quantum@$PQ" --silent >/dev/null
  GOT="sha512-$(openssl dgst -sha512 -binary "noble-post-quantum-$PQ.tgz" | base64 | tr -d '\n')"
  [ "$GOT" = "$WANT" ] || { echo "post-quantum tarball checksum mismatch" >&2; exit 1; }
  printf '{"private":true,"dependencies":{"@noble/post-quantum":"%s","esbuild":"%s"}}\n' "$PQ" "$ESB" > package.json
  npm install --ignore-scripts --no-audit --no-fund --silent
  node node_modules/esbuild/install.js >/dev/null 2>&1 || true
  cat > entry.js <<'EOF'
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
// ML-KEM-768 (FIPS 203) for Lullwire Relay: keygen from a 64-byte seed (d||z),
// encapsulate to a 1184-byte key, decapsulate a 1088-byte ciphertext.
export const keygen = seed => ml_kem768.keygen(seed);
export const encapsulate = publicKey => ml_kem768.encapsulate(publicKey);
export const decapsulate = (cipherText, secretKey) => ml_kem768.decapsulate(cipherText, secretKey);
EOF
  npx esbuild entry.js --bundle --format=iife --global-name=LULLWIRE_MLKEM --platform=neutral --target=es2020 --legal-comments=inline --log-level=warning \
    --footer:js="if (typeof module !== 'undefined' && module.exports) module.exports = LULLWIRE_MLKEM; else self.LULLWIRE_MLKEM = LULLWIRE_MLKEM;" --outfile=mlkem.body.js
)
{ printf '%s\n' "// ML-KEM-768 from @noble/post-quantum 0.7.1 (MIT, Paul Miller, https://github.com/paulmillr/noble-post-quantum)," "// with @noble/hashes 2.4.0 (MIT). Bundled unminified with esbuild 0.28.2 by scripts/vendor-mlkem.sh;" "// npm integrity of the post-quantum tarball: $WANT" "// The MIT notice for both libraries is in LICENSES.md."; cat "$T/mlkem.body.js"; } > web/vendor/mlkem.js
sha256sum web/vendor/mlkem.js
