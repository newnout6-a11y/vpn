#!/bin/sh
set -eu
[ "$$" = 1 ] && [ -f /vpn-test-guest ] || exit 77
export PATH=/bin
ip() { /sbin/ip -c=never "$@"; }
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
grep -qw vpn_lab_guest /proc/cmdline || exit 77
finish() {
    rc=$?
    set +e
    if [ "$rc" -ne 0 ]; then
        for log in /run/*.log; do
            echo "DEBUG $log"
            tail -25 "$log"
        done
        ip -4 rule show
        ip -4 route show table all
    fi
    echo "LAB EXIT $rc"
    /bin/busybox poweroff -f
}
trap finish EXIT
umask 077
export GOMAXPROCS=1
head -c 16 /dev/urandom >/run/test-seed
marker=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
echo "LAB MARKER $marker"
uname -rv
ip -V
tcpdump --version
sing-box version
insmod /tun.ko
insmod /veth.ko
[ -c /dev/net/tun ]
ip netns add peer
ip link add lan0 type veth peer name lan1
ip link set lan1 netns peer
ip link set lo up
ip addr add 198.18.1.1/29 dev lan0
ip link set lan0 up
# Unassigned on this isolated wire: no route from the client to the origin
# except through the peer's encrypted listener on .2.
ip route add default via 198.18.1.3 dev lan0
/sbin/ip -c=never netns exec peer /sbin/ip link set lo up
/sbin/ip -c=never netns exec peer /sbin/ip addr add 198.18.1.2/29 dev lan1
/sbin/ip -c=never netns exec peer /sbin/ip link set lan1 up
/sbin/ip -c=never netns exec peer /sbin/ip addr add 192.0.2.17/32 dev lo
/sbin/ip -c=never netns exec peer /sbin/ip addr add 192.0.2.53/32 dev lo

wait_for() {
    i=0
    until [ -f "$1" ] && grep -Fq "$2" "$1"; do
        i=$((i + 1))
        [ "$i" -lt 150 ] || { echo "timeout: $2"; return 1; }
        sleep 0.1
    done
}

snapshot() {
    ip -o link
    ip -o -4 addr show
    ip -o -6 addr show
    ip -4 rule show
    ip -6 rule show
    ip -4 route show table all
    ip -6 route show table all
    sha256sum /etc/resolv.conf
}

peer_start() {
    : >/run/peer.log
    /sbin/ip -c=never netns exec peer /bin/sing-box run --disable-color -c stdin \
        </run/peer.json >/run/peer.log 2>&1 &
    peer=$!
    wait_for /run/peer.log 'sing-box started'
    echo "PEER started $peer"
}

client_start() {
    echo "CONNECT $1"
    lab config "$1" >/run/client.json
    sing-box check --disable-color -c stdin </run/client.json
    # The child shell may not have opened its redirection when wait_for first runs.
    : >/run/client.log
    sing-box run --disable-color -c stdin </run/client.json >/run/client.log 2>&1 &
    client=$!
    wait_for /run/client.log 'sing-box started'
    lab ready
    if [ "$1" = proxy ]; then
        [ ! -e /sys/class/net/labtun0 ]
        lab proxy-ready
    else
        ip -4 route get 192.0.2.17 | grep 'dev labtun0'
        ip -4 route get 198.18.1.2 | grep 'dev lan0'
        lab tun-ready
    fi
    echo "ACTIVE $1"
    snapshot
}

client_stop() {
    kill -TERM "$client"
    wait "$client"
    if [ "$1" = proxy ]; then
        lab proxy-released
    fi
    [ ! -e /sys/class/net/labtun0 ]
    snapshot >/run/after
    echo "AFTER $1"
    cat /run/after
    diff -u /run/before /run/after
    echo "RESTORED $1"
}

unavailable() {
    lab unavailable "absent-$1-$marker"
    echo "UNAVAILABLE $1"
}

traffic() {
    before_rx=$(cat /sys/class/net/labtun0/statistics/rx_packets)
    before_tx=$(cat /sys/class/net/labtun0/statistics/tx_packets)
    lab http "http-$1-$marker"
    lab udp "udp-$1-$marker"
    lab dns "dns-$1-$marker"
    after_rx=$(cat /sys/class/net/labtun0/statistics/rx_packets)
    after_tx=$(cat /sys/class/net/labtun0/statistics/tx_packets)
    [ "$after_rx" -gt "$before_rx" ]
    [ "$after_tx" -gt "$before_tx" ]
    echo "TRAFFIC $1 rx=$((after_rx-before_rx)) tx=$((after_tx-before_tx))"
}

capture() {
    # Two simultaneous captures on one emulated CPU. Request 32 MiB each
    # (64 MiB of 768 MiB total), preserving full frames and the zero-loss gate.
    tcpdump -p -U --immediate-mode -B 32768 -i "$1" -s 0 -Z root -w "/run/$1.pcap" \
        >"/run/$1.log" 2>&1 &
    cap=$!
    wait_for "/run/$1.log" 'listening on'
}

emit_capture() {
    kill -TERM "$2"
    wait "$2"
    echo "CAPTURE $1"
    cat "/run/$1.log"
    grep -q '^0 packets dropped by kernel' "/run/$1.log"
    echo "BEGIN-PCAP $1"
    base64 "/run/$1.pcap"
    echo "END-PCAP $1"
}

/sbin/ip -c=never netns exec peer /bin/lab speed-server "$marker" >/run/speed.log 2>&1 &
speed=$!
/sbin/ip -c=never netns exec peer /bin/lab http-server >/run/http.log 2>&1 &
http=$!
/sbin/ip -c=never netns exec peer /bin/lab udp-server >/run/udp.log 2>&1 &
udp=$!
/sbin/ip -c=never netns exec peer /bin/lab dns-server >/run/dns.log 2>&1 &
dns=$!
wait_for /run/http.log 'ORIGIN ready'
wait_for /run/speed.log 'SPEED ready'
wait_for /run/udp.log 'UDP ready'
wait_for /run/dns.log 'DNS ready'
lab config peer >/run/peer.json
peer_start
/sbin/ip -c=never netns exec peer /sbin/ip -c=never -4 route show table all
ip -4 route get 192.0.2.17 | grep 'via 198.18.1.3 dev lan0'
unavailable before
snapshot >/run/before
echo BEFORE
cat /run/before
capture lan0
wire=$cap

client_start mixed
capture labtun0
tun=$cap
traffic mixed
lab probe "check-$marker"

# An ordinary peer outage leaves the client and capture running. Re-establish
# only the peer, then require fresh requests and a fresh DNS name to succeed.
kill -TERM "$peer"
wait "$peer"
unavailable outage
kill -0 "$client"
peer_start
traffic recovered
emit_capture labtun0 "$tun"
client_stop mixed
unavailable after

client_start gvisor
traffic gvisor
lab speed "$marker"
client_stop gvisor
client_start proxy
lab proxy "proxy-$marker"
client_stop proxy
emit_capture lan0 "$wire"
kill -TERM "$peer"
wait "$peer"
kill -TERM "$http" "$udp" "$dns" "$speed"
cat /run/http.log /run/udp.log /run/dns.log /run/speed.log
echo "LAB PASS"
