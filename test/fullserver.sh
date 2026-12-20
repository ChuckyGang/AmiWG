#!/bin/bash
# Full-tunnel WireGuard server on this Linux box for testing AmiWG:
# kernel WireGuard + IP forwarding + NAT, so the Amiga can reach the
# internet through the tunnel. Needs root:
#
#   sudo bash test/fullserver.sh up   [server.conf]
#   sudo bash test/fullserver.sh down
#
# Uses the keys from test/amiga/server.conf (the same pair the Amiga's
# configs use), interface "wgami", 10.8.0.1/24, UDP port 51822, so it can
# run next to test/realserver.py (port 51820). "down" undoes everything,
# including the ip_forward setting.
set -e
IF=wgami
PORT=51822
NET=10.8.0.0/24
STATE=/run/amiwg-fullserver.state
here=$(cd "$(dirname "$0")" && pwd)
CONF=${2:-$here/amiga/server.conf}

[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

field() {   # field <Name> <Section>
	awk -v want="$1" -v sec="[$2]" '
		/^\[/ { in_sec = ($0 == sec) }
		in_sec && $1 == want { sub(/^[^=]*=[ \t]*/, ""); print; exit }' "$CONF"
}

case "$1" in
up)
	[ -e "$STATE" ] && { echo "already up (run: down)"; exit 1; }
	priv=$(field PrivateKey Interface)
	peer=$(field PublicKey Peer)
	psk=$(field PresharedKey Peer)
	dev=$(ip route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
	[ -n "$priv" ] && [ -n "$peer" ] && [ -n "$dev" ] || { echo "cannot read keys or default route"; exit 1; }

	echo "fwd=$(cat /proc/sys/net/ipv4/ip_forward)" > "$STATE"
	echo "dev=$dev" >> "$STATE"

	ip link add $IF type wireguard
	keyf=$(mktemp); chmod 600 "$keyf"; echo "$priv" > "$keyf"
	args=(peer "$peer" allowed-ips 10.8.0.2/32)
	if [ -n "$psk" ]; then pskf=$(mktemp); chmod 600 "$pskf"; echo "$psk" > "$pskf"; args+=(preshared-key "$pskf"); fi
	wg set $IF private-key "$keyf" listen-port $PORT "${args[@]}"
	rm -f "$keyf" ${pskf:+"$pskf"}
	ip addr add 10.8.0.1/24 dev $IF
	ip link set $IF mtu 1420 up

	echo 1 > /proc/sys/net/ipv4/ip_forward
	iptables -I INPUT   -p udp --dport $PORT -m comment --comment amiwg -j ACCEPT
	iptables -I FORWARD -i $IF -m comment --comment amiwg -j ACCEPT
	iptables -I FORWARD -o $IF -m state --state RELATED,ESTABLISHED -m comment --comment amiwg -j ACCEPT
	iptables -t nat -A POSTROUTING -s $NET -o "$dev" -m comment --comment amiwg -j MASQUERADE
	# Clamp TCP MSS to the tunnel MTU, in case the Amiga's stack does not.
	iptables -t mangle -A FORWARD -i $IF -p tcp --tcp-flags SYN,RST SYN -m comment --comment amiwg -j TCPMSS --clamp-mss-to-pmtu
	iptables -t mangle -A FORWARD -o $IF -p tcp --tcp-flags SYN,RST SYN -m comment --comment amiwg -j TCPMSS --clamp-mss-to-pmtu

	echo "up: $IF 10.8.0.1/24 on UDP $PORT, NAT out via $dev"
	echo "check with: sudo wg show $IF"
	;;
down)
	[ -e "$STATE" ] || { echo "not up"; exit 0; }
	. "$STATE"
	iptables -D INPUT   -p udp --dport $PORT -m comment --comment amiwg -j ACCEPT || true
	iptables -D FORWARD -i $IF -m comment --comment amiwg -j ACCEPT || true
	iptables -D FORWARD -o $IF -m state --state RELATED,ESTABLISHED -m comment --comment amiwg -j ACCEPT || true
	iptables -t nat -D POSTROUTING -s $NET -o "$dev" -m comment --comment amiwg -j MASQUERADE || true
	iptables -t mangle -D FORWARD -i $IF -p tcp --tcp-flags SYN,RST SYN -m comment --comment amiwg -j TCPMSS --clamp-mss-to-pmtu || true
	iptables -t mangle -D FORWARD -o $IF -p tcp --tcp-flags SYN,RST SYN -m comment --comment amiwg -j TCPMSS --clamp-mss-to-pmtu || true
	ip link del $IF 2>/dev/null || true
	echo "$fwd" > /proc/sys/net/ipv4/ip_forward
	rm -f "$STATE"
	echo "down: removed $IF, rules and restored ip_forward=$fwd"
	;;
*)
	echo "usage: sudo bash $0 up|down [server.conf]"; exit 1 ;;
esac
