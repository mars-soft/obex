#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:?usage: install-vps.sh <path-to-obex-binary> <tailnet-ip:port>}"
TAILNET_ADDR="${2:?usage: install-vps.sh <path-to-obex-binary> <tailnet-ip:port>}"

if ! id -u obex >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/obex --shell /usr/sbin/nologin obex
fi

install -d -m 0700 -o obex -g obex /var/lib/obex
install -d -m 0750 -o root -g obex /etc/obex
install -m 0755 "$BIN_SRC" /usr/local/bin/obex
printf 'OBEX_TAILNET_ADDR=%s\n' "$TAILNET_ADDR" > /etc/obex/obex.env
chmod 0640 /etc/obex/obex.env
chown root:obex /etc/obex/obex.env

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
install -m 0644 "$SCRIPT_DIR/obex.service" /etc/systemd/system/obex.service
systemctl daemon-reload
systemctl enable --now obex.service
echo "obex installed and bound exclusively to $TAILNET_ADDR (no public ports, no tailscale serve)"
