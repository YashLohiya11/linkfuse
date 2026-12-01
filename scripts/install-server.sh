#!/usr/bin/env bash
# Install the LinkFuse relay on Ubuntu (e.g. a free Oracle Cloud VM).
#
#   sudo ./install-server.sh ./linkfused-linux-amd64 [public-ip]
#
# Safe to run again: it keeps an existing key unless you delete
# /etc/linkfuse/server.json first. Prints the client config at the end.
set -euo pipefail

BIN=${1:?usage: install-server.sh <linkfused binary> [public-ip]}
PORT=51820
SUBNET=10.77.0.0/24
TUN=lf0

if [[ $EUID -ne 0 ]]; then
  echo "run with sudo" >&2
  exit 1
fi

PUBLIC_IP=${2:-$(curl -fsS -4 https://ifconfig.me || true)}
if [[ -z "$PUBLIC_IP" ]]; then
  echo "could not find this server's public IP; pass it as the second argument" >&2
  exit 1
fi
WAN=$(ip -4 route show default | awk '{print $5; exit}')

echo "== installing binary"
install -m 0755 "$BIN" /usr/local/bin/linkfused
mkdir -p /etc/linkfuse
chmod 700 /etc/linkfuse

if [[ ! -f /etc/linkfuse/server.json ]]; then
  echo "== generating a new key"
  /usr/local/bin/linkfused -genconfig -server-ip "$PUBLIC_IP" -config /etc/linkfuse/server.json > /etc/linkfuse/client.json
  chmod 600 /etc/linkfuse/client.json
fi

echo "== enabling IP forwarding"
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-linkfuse.conf
sysctl -q -p /etc/sysctl.d/99-linkfuse.conf

echo "== firewall (iptables) on $WAN"
if ! dpkg -s iptables-persistent >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q iptables-persistent >/dev/null
fi
# add RULE... only if it is not there yet (-C checks)
add() { local table=$1 chain=$2; shift 2; iptables -t "$table" -C "$chain" "$@" 2>/dev/null || iptables -t "$table" -I "$chain" 1 "$@"; }
add filter INPUT -p udp --dport "$PORT" -j ACCEPT
add filter FORWARD -i "$TUN" -j ACCEPT
add filter FORWARD -o "$TUN" -m state --state RELATED,ESTABLISHED -j ACCEPT
add nat POSTROUTING -s "$SUBNET" -o "$WAN" -j MASQUERADE
add mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
netfilter-persistent save >/dev/null

echo "== systemd service"
cat > /etc/systemd/system/linkfused.service <<'EOF'
[Unit]
Description=LinkFuse relay
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/linkfused -config /etc/linkfuse/server.json
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now linkfused >/dev/null 2>&1
systemctl restart linkfused
sleep 1
systemctl is-active linkfused

echo
echo "== client config (save as client.json next to linkfuse.exe; keep it secret):"
cat /etc/linkfuse/client.json
