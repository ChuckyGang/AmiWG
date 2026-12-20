#!/bin/bash
# Interop test against the Linux kernel's WireGuard, no root needed:
#   unshare -rn bash test/kernel_test.sh      (make test does this)
# The kernel side is wg0 = 10.9.0.1 listening on 127.0.0.1:51820; our
# client (host/wgtest) is 10.9.0.2.
set -u
cd "$(dirname "$0")/.."
WGT=host/wgtest
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail=0

ip link set lo up

kpriv=$(wg genkey); kpub=$(echo "$kpriv" | wg pubkey)
cpriv=$(wg genkey); cpub=$(echo "$cpriv" | wg pubkey)
psk=$(wg genpsk)

setup_kernel() {   # $1 = extra peer args
	ip link del wg0 2>/dev/null
	ip link add wg0 type wireguard
	echo "$kpriv" > "$T/kpriv"
	wg set wg0 private-key "$T/kpriv" listen-port 51820 peer "$cpub" allowed-ips 10.9.0.2/32 $1
	ip addr add 10.9.0.1/24 dev wg0
	ip link set wg0 up
}

write_conf() {     # $1 = file, $2 = extra [Interface] lines, $3 = extra [Peer] lines
	cat > "$1" <<EOF
# test config
[Interface]
PrivateKey = $cpriv
Address = 10.9.0.2/24, fd00::2/64
DNS = 10.9.0.1, example.com
$2

[Peer]
PublicKey = $kpub
Endpoint = 127.0.0.1:51820
AllowedIPs = 10.9.0.0/24, ::/0
$3
EOF
}

check() {          # $1 = name, rest = command
	local name=$1; shift
	if out=$("$@" 2>"$T/err"); then
		echo "PASS $name: $out"
	else
		echo "FAIL $name: $out"; sed 's/^/    /' "$T/err"
		fail=1
	fi
}

# 1. Plain handshake (we initiate) + ping.
setup_kernel ""
write_conf "$T/c1.conf" "" ""
check "initiate+ping" $WGT "$T/c1.conf" ping 10.9.0.1 5

# 2. Preshared key.
echo "$psk" > "$T/psk"
setup_kernel "preshared-key $T/psk"
write_conf "$T/c2.conf" "" "PresharedKey = $psk"
check "psk" $WGT "$T/c2.conf" ping 10.9.0.1 3

# 3. Wrong PSK must not connect.
write_conf "$T/c3.conf" "" "PresharedKey = $(wg genpsk)"
if $WGT "$T/c3.conf" ping 10.9.0.1 1 >/dev/null 2>&1; then echo "FAIL wrong-psk connected"; fail=1
else echo "PASS wrong-psk: refused"; fi

# 4. The kernel initiates: it pings us; we answer as responder.
setup_kernel "endpoint 127.0.0.1:51821"
write_conf "$T/c4.conf" "ListenPort = 51821" ""
$WGT "$T/c4.conf" serve 6 > "$T/serve.out" 2>"$T/serve.err" &
sp=$!
sleep 0.5
if ping -c 4 -i 0.5 -W 2 10.9.0.2 > "$T/ping.out" 2>&1; then pres=ok; else pres=bad; fi
wait $sp; sres=$?
if [ "$pres" = ok ] && [ $sres = 0 ]; then echo "PASS responder: $(cat "$T/serve.out")"
else echo "FAIL responder: ping=$pres serve=$sres $(cat "$T/serve.out")"; sed 's/^/    /' "$T/serve.err" "$T/ping.out"; fail=1; fi

# 5. Big and odd-sized packets for 20 s, clock x10: a rekey on the way.
setup_kernel ""
write_conf "$T/c5.conf" "" ""
check "rekey stream (x10 clock)" $WGT -s 10 "$T/c5.conf" stream 10.9.0.1 20

# 6. Kernel side restarts with fresh state mid-session. WireGuard only
# notices after KEEPALIVE + REKEY_TIMEOUT (15 s) without a reply, then
# handshakes again; the pings after that must get through.
setup_kernel ""
( sleep 3; setup_kernel "" ) &
out=$($WGT "$T/c1.conf" stream 10.9.0.1 25 2>"$T/err")
wait
read -r _ sent _ rep _ hs _ <<<"$out"
if [ "$hs" -ge 2 ] && [ "$rep" -ge 80 ] && [ "$rep" -le $((sent - 100)) ]; then echo "PASS peer restart: $out"
else echo "FAIL peer restart: $out"; sed 's/^/    /' "$T/err"; fail=1; fi

exit $fail
