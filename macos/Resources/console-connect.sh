#!/bin/zsh
# Hidden-password launcher bundled next to svpnctl inside SVPN.app/Contents/Resources.
# Usage: console-connect.sh GATEWAY PIN USER ROUTES_CSV GATEWAY_ROUTES(0|1) MTU
set -euo pipefail

GATEWAY="${1:?gateway required}"
PIN="${2:?certificate fingerprint required}"
VPN_USER="${3:?username required}"
ROUTES_CSV="${4:-}"
USE_GATEWAY_ROUTES="${5:-0}"
MTU="${6:-1400}"

HERE="${0:A:h}"
ENGINE="${SVPNCTL:-$HERE/svpnctl}"
if [[ ! -x "$ENGINE" ]]; then
  print -u2 "svpnctl engine not found next to this script: $ENGINE"
  exit 1
fi

print -n "SVPN password for ${VPN_USER} (hidden): " > /dev/tty
stty -echo < /dev/tty
IFS= read -r PASSWORD < /dev/tty
stty echo < /dev/tty
print "" > /dev/tty
if [[ -z "$PASSWORD" ]]; then
  print -u2 "empty password"
  exit 1
fi

ARGS=("$GATEWAY" --servercert "$PIN" --username "$VPN_USER" --password-stdin --mtu "$MTU")
if [[ "$USE_GATEWAY_ROUTES" == "1" ]]; then
  ARGS+=(--gateway-routes)
fi
if [[ -n "$ROUTES_CSV" ]]; then
  IFS=',' read -r -A ROUTES <<< "$ROUTES_CSV"
  for r in "${ROUTES[@]}"; do
    r="${r//[[:space:]]/}"
    [[ -n "$r" ]] && ARGS+=(--route "$r")
  done
fi

print "Running: sudo svpnctl connect (password passed on stdin only)"
# sudo asks for the macOS account password on the terminal if needed, then forwards stdin to svpnctl.
exec sudo "$ENGINE" connect "${ARGS[@]}" <<< "$PASSWORD"
