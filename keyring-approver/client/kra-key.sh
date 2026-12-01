#!/bin/sh
# secretsd key source:  secretsd -k "exec:/path/to/kra-key.sh"
# ACTION=load -> ask the approval server for this machine's keyring key (needs a human approval).
# Any other action is refused: the keyring key is derived by the server and must never be stored locally.
# Optional env: KRA_KEYRING (default: login), KRA_CONFIG_DIR, KRA_NODE (default: node on PATH).
[ "$ACTION" = load ] || { echo "kra-key: refusing ACTION=$ACTION (the keyring key is derived by the server)" >&2; exit 1; }
DIR=$(cd "$(dirname "$0")" && pwd)
exec "${KRA_NODE:-node}" "$DIR/kra.ts" fetch --name "${KRA_KEYRING:-login}"
