#!/usr/bin/env bash
# wg_gateway_setup.sh  -  CSA Online, Sessions 32 and 33
# Turns a small Ubuntu 24.04 EC2 instance into the WireGuard door to the
# ictak.lab training network, and writes one VPN config per learner.
#
#   sudo bash wg_gateway_setup.sh 40            # 40 learners + 1 trainer
#   sudo bash wg_gateway_setup.sh 40 1.2.3.4    # same, with the endpoint IP given
#
# Learners reach ONLY the lab subnet (10.32.0.0/16): no internet through
# the tunnel, and no learner-to-learner traffic.
set -euo pipefail

N="${1:-40}"
ENDPOINT="${2:-}"
LAB_NET="10.32.0.0/16"
VPN_NET="10.99.0.0/24"
SERVER_IP="10.99.0.1"
PORT=51820
OUT=/root/wg-peers

[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard zip curl iptables >/dev/null

# Public endpoint: use the Elastic IP if one is attached (IMDSv2).
if [[ -z "$ENDPOINT" ]]; then
  TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token \
          -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
  ENDPOINT=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \
          http://169.254.169.254/latest/meta-data/public-ipv4)
fi
[[ -n "$ENDPOINT" ]] || { echo "No public IP found. Pass it as the 2nd argument."; exit 1; }

IF=$(ip route show default | awk '{print $5; exit}')    # usually ens5

echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-wg.conf
sysctl -q -p /etc/sysctl.d/99-wg.conf

umask 077
mkdir -p "$OUT"
cd /etc/wireguard
[[ -f server.key ]] || wg genkey | tee server.key | wg pubkey > server.pub
SERVER_PRIV=$(cat server.key)
SERVER_PUB=$(cat server.pub)

cat > wg0.conf <<EOF
[Interface]
Address = ${SERVER_IP}/24
ListenPort = ${PORT}
PrivateKey = ${SERVER_PRIV}
# learners -> lab only; replies allowed back; everything else from wg0 dropped
PostUp = iptables -t nat -A POSTROUTING -s ${VPN_NET} -d ${LAB_NET} -o ${IF} -j MASQUERADE
PostUp = iptables -A FORWARD -i wg0 -o ${IF} -d ${LAB_NET} -j ACCEPT
PostUp = iptables -A FORWARD -i ${IF} -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostUp = iptables -A FORWARD -i wg0 -j DROP
PostDown = iptables -t nat -D POSTROUTING -s ${VPN_NET} -d ${LAB_NET} -o ${IF} -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -o ${IF} -d ${LAB_NET} -j ACCEPT
PostDown = iptables -D FORWARD -i ${IF} -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostDown = iptables -D FORWARD -i wg0 -j DROP
EOF

add_peer () {   # name  last-octet
  local name=$1 oct=$2 priv pub
  priv=$(wg genkey); pub=$(echo "$priv" | wg pubkey)
  cat >> wg0.conf <<EOF

[Peer]
# ${name}
PublicKey = ${pub}
AllowedIPs = 10.99.0.${oct}/32
EOF
  cat > "${OUT}/${name}.conf" <<EOF
[Interface]
# ${name} - ictak.lab training network
PrivateKey = ${priv}
Address = 10.99.0.${oct}/32

[Peer]
PublicKey = ${SERVER_PUB}
Endpoint = ${ENDPOINT}:${PORT}
AllowedIPs = ${LAB_NET}
PersistentKeepalive = 25
EOF
}

add_peer trainer 2
for i in $(seq 1 "$N"); do
  add_peer "$(printf 'student%02d' "$i")" $((10 + i))
done

systemctl enable --now wg-quick@wg0 >/dev/null 2>&1 || systemctl restart wg-quick@wg0
systemctl restart wg-quick@wg0

(cd "$OUT" && rm -f ../wg-peers.zip && zip -q ../wg-peers.zip ./*.conf)
echo
echo "Gateway up on ${ENDPOINT}:${PORT}/udp  (interface ${IF})"
echo "Configs: ${OUT}/  and  /root/wg-peers.zip"
echo "Copy the zip off with: scp ubuntu@${ENDPOINT}:/tmp/wg-peers.zip ."
cp /root/wg-peers.zip /tmp/wg-peers.zip && chown ubuntu:ubuntu /tmp/wg-peers.zip 2>/dev/null || true
