#!/usr/bin/env bash
# Install dedicated MikroTik WireGuard relay ports on RU-1 or KZ-1.
set -euo pipefail
case "$(hostname -s | tr '[:upper:]' '[:lower:]')" in
  ru-1)
    public=141.98.191.47
    paths=('52831 ru-fi1-a 10.77.243.14 10.77.243.13' '52832 ru-fi2-a 10.77.243.2 10.77.243.1' '52833 ru-ee1-a 10.77.243.8 10.77.243.7')
    ;;
  kz-1)
    public=5.180.40.128
    paths=('52831 kz-fi1-main 10.77.242.10 10.77.242.9' '52832 kz-fi2 10.77.241.2 10.77.241.1' '52833 kz-ee1-main 10.77.242.6 10.77.242.5')
    ;;
  *) echo "Unsupported relay host" >&2; exit 1 ;;
esac
[[ $(id -u) == 0 ]]
[[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]
ip -4 addr show dev ens3 | grep -qw "$public"
for path in "${paths[@]}"; do
  read -r port iface target source <<< "$path"
  ip -4 route get "$target" | grep -qw "$iface"
  ip -4 addr show dev "$iface" | grep -qw "$source"
done
install -d -m 755 /etc/vpn-relay
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
{
  echo 'table ip guard_mt_relay {'
  echo ' chain ingress { type nat hook prerouting priority dstnat; policy accept;'
  for path in "${paths[@]}"; do
    read -r port iface target source <<< "$path"
    echo "  iifname \"ens3\" ip daddr $public udp dport $port dnat to $target:51821"
  done
  echo ' }'
  echo ' chain enforce_transit { type filter hook forward priority -10; policy accept;'
  for path in "${paths[@]}"; do
    read -r port iface target source <<< "$path"
    echo "  ct direction original ct status dnat ip daddr $target udp dport 51821 oifname != \"$iface\" drop"
  done
  echo ' }'
  echo ' chain tunnel_source { type nat hook postrouting priority srcnat - 5; policy accept;'
  for path in "${paths[@]}"; do
    read -r port iface target source <<< "$path"
    echo "  oifname \"$iface\" ct status dnat ip daddr $target udp dport 51821 snat to $source"
  done
  echo ' }'
  echo '}'
} > "$tmp"
# Replace only our own table in one atomic nftables transaction.
if nft list table ip guard_mt_relay >/dev/null 2>&1; then
  sed -i '1i delete table ip guard_mt_relay' "$tmp"
fi
nft -c -f "$tmp"
if command -v ufw >/dev/null && ufw status | head -1 | grep -q '^Status: active'; then
  for path in "${paths[@]}"; do
    read -r port iface target source <<< "$path"
    ufw route allow in on ens3 out on "$iface" to "$target" port 51821 proto udp comment 'Guard MikroTik relay'
  done
fi
nft -f "$tmp"
sed '/^delete table ip guard_mt_relay$/d' "$tmp" > /etc/vpn-relay/guard-mt-relay.nft
cat > /etc/systemd/system/guard-mt-relay.service <<'UNIT'
[Unit]
Description=Guard MikroTik WireGuard relay
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '/usr/sbin/nft list table ip guard_mt_relay >/dev/null 2>&1 && /usr/sbin/nft delete table ip guard_mt_relay; /usr/sbin/nft -f /etc/vpn-relay/guard-mt-relay.nft'
ExecStop=/usr/sbin/nft delete table ip guard_mt_relay
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now guard-mt-relay.service
nft list table ip guard_mt_relay
