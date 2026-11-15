#!/bin/sh
# A transparent proxy on the router changes the path a forwarded connection
# takes. UA3F in TPROXY mode marks every TCP packet in prerouting and routes
# it to a local socket, so a controlled client's connection to a remote host
# reaches the router's input hook with the remote address still as its
# destination. forward_guard never sees it; the full input stack has to decide:
#
#   1. ip nds_mangle ndsPRE (priority -150) marks authenticated clients 0x30000
#      before ip nds_nat ndsPRE (priority -100) redirects unauthenticated port 80
#      to the captive portal listener (:2050).
#   2. inet proxy prerouting (priority 20) intercepts remote TCP via TPROXY.
#   3. ip nds_filter ndsINP -> ndsRTR (priority -100) lets non-local TPROXY
#      destinations pass (fib daddr type != local) while still rejecting
#      unlisted router-local ports.
#   4. inet odac_guard input_guard (priority -10) enforces MAC/IPv4 binding,
#      gate online state, upstream portal blocking, and private/CGNAT blocking.
#   5. inet fw4 input -> input_odac (priority 0), populated by firewall-include,
#      admits guard-verified non-local TPROXY packets without opening local
#      router services.
#
# Run as   unshare -rnm sh tests/platform/firewall_tproxy_test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$here/..; [ -d "$repo/device-access" ] || repo=$here/../..
fw="$repo/device-access/files/usr/libexec/odac-firewall"
fw_inc="$repo/device-access/files/etc/odac/firewall-include"
nds_patch="$repo/odac-opennds/patches/200-tproxy-and-no-flowtable.patch"
[ "$(id -u)" -eq 0 ] || { echo 'run inside unshare -rnm' >&2; exit 2; }
mount -t tmpfs tmpfs /run; mkdir -p /run/netns /run/bin
mount -t sysfs sysfs /sys
ip netns add client
ip link add odactest0 type veth peer name c0 netns client
ip link set lo up; ip link set odactest0 up
ip addr add 10.250.6.1/24 dev odactest0
# An uplink with a default route, as on the router: remote destinations
# resolve to an ordinary unicast route, not to a local one.
ip link add up0 type dummy; ip link set up0 up
ip addr add 198.51.100.254/24 dev up0; ip route add default via 198.51.100.1
ip netns exec client sh -c "ip link set lo up; ip link set c0 address aa:bb:cc:dd:ee:02; ip link set c0 up; ip addr add 10.250.6.2/24 dev c0; ip route add default via 10.250.6.1"
echo 1 > /proc/sys/net/ipv4/ip_forward
pass=0; fail=0
ok() { pass=$((pass+1)); echo "ok - $1"; }
bad() { fail=$((fail+1)); echo "not ok - $1"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', expected '$3')"; fi; }

# Verify openNDS patch contracts directly.
grep -Fq 'nft add chain ip nds_mangle ndsPRE "{ type filter hook prerouting priority -150 ; }"' "$nds_patch"
check 'openNDS patch sets nds_mangle ndsPRE priority -150' "$?" 0
grep -Fq 'nft insert rule ip nds_filter ndsRTR fib daddr type != local counter accept' "$nds_patch"
check 'openNDS patch lets non-local TPROXY traffic pass ndsRTR' "$?" 0
grep -Fq -- '-		nft add rule ip nds_filter nds_ft_OUT meta l4proto { tcp, udp } flow offload @ndsftOUT counter' "$nds_patch"
check 'openNDS patch removes ndsftOUT flow offload rule' "$?" 0

# The proxy: UA3F's own rules, skipping local router subnets and intercepting remote TCP.
ip rule add fwmark 0x1c9 lookup 457
ip route add local default dev lo table 457
if ! nft -f - >/dev/null 2>/tmp/tproxy.err <<'EOF'
table inet proxy {
    set lan4 {
        type ipv4_addr; flags interval;
        elements = { 10.250.6.0/24, 127.0.0.0/8 }
    }
    chain prerouting {
        type filter hook prerouting priority 20; policy accept;
        ip daddr @lan4 return
        meta l4proto tcp ct direction reply return
        meta l4proto tcp meta mark set 0x000001c9 tproxy ip to 127.0.0.1:1080 accept
    }
}
EOF
then
    echo 'SKIPPED: kernel has no nft tproxy support' >&2
    sed 's/^/  /' /tmp/tproxy.err >&2
    exit 77
fi

accepted=/run/accepted
: > "$accepted"
python3 - "$accepted" <<'EOF' &
import select, socket, sys
log = sys.argv[1]

def listener(host, port, transparent=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if transparent:
        s.setsockopt(socket.SOL_IP, 19, 1)  # IP_TRANSPARENT
    s.bind((host, port))
    s.listen(16)
    return s

tproxy = listener("127.0.0.1", 1080, transparent=True)
portal = listener("10.250.6.1", 2050)
ssh = listener("10.250.6.1", 22)
socks = [tproxy, portal, ssh]

while True:
    readable, _, _ = select.select(socks, [], [])
    for srv in readable:
        c, peer = srv.accept()
        try:
            c.settimeout(1.0)
            try:
                c.recv(4096)
            except Exception:
                pass
            if srv is tproxy:
                orig_ip, orig_port = c.getsockname()[:2]
                with open(log, "a") as f:
                    f.write("%s %s:%d\n" % (peer[0], orig_ip, orig_port))
                body = b"ok"
            elif srv is portal:
                body = b"PORTAL_2050"
            else:
                body = b"ROUTER_SSH"
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        finally:
            c.close()
EOF
proxy_pid=$!
sleep 2

# Stub uci and rewrite firewall-include's odac-firewall path into this sandbox.
cat > /run/bin/uci <<'EOF'
#!/bin/sh
[ "${1:-}" = "-q" ] && shift
[ "${1:-}" = "get" ] || exit 1
case "${2:-}" in
    odac.main.interface) echo odactest0 ;;
    odac.main.gateway) echo 10.250.6.1 ;;
    odac.main.portal_port) echo 2080 ;;
    odac.main.portal_https_port) echo 8443 ;;
    odac.main.zone) echo odac ;;
    odac.main.enabled) echo 1 ;;
    odac.main.upstream) echo 203.0.113.10 ;;
    *) exit 1 ;;
esac
EOF
chmod +x /run/bin/uci
sed "s|/usr/libexec/odac-firewall|$fw|g" "$fw_inc" > /run/firewall-include
chmod +x /run/firewall-include

accepted_count() { wc -l < "$accepted" | tr -d ' '; }
client_get() {
    out=$(ip netns exec client curl -s --noproxy '*' --max-time 3 "http://$1:$2/" 2>/dev/null)
    rc=$?
    printf '%s|%s\n' "$rc" "$out"
}

# Build openNDS + fw4 + firewall-include (odac_guard + input_odac tproxy rule).
# NDS_AUTH=1 marks client 0x30000 in nds_mangle; AUTHORISED=1 binds in odac_guard; ONLINE=1 opens gate.
build_stack() {
    nft delete table ip nds_mangle 2>/dev/null
    nft delete table ip nds_nat 2>/dev/null
    nft delete table ip nds_filter 2>/dev/null
    nft delete table inet fw4 2>/dev/null
    nft delete table inet odac_guard 2>/dev/null

    nds_rule=''
    if [ "${NDS_AUTH:-0}" = 1 ]; then
        nds_rule='ether saddr aa:bb:cc:dd:ee:02 ip saddr 10.250.6.2 counter meta mark set meta mark | 0x00030000 accept'
    fi

    nft -f - <<EOF || { echo 'nds/fw4 setup failed' >&2; exit 1; }
table ip nds_mangle {
    chain ndsPRE {
        type filter hook prerouting priority -150; policy accept;
        iifname "odactest0" jump ndsOUT
    }
    chain ndsOUT {
        $nds_rule
    }
}
table ip nds_nat {
    chain ndsPRE {
        type nat hook prerouting priority -100; policy accept;
        iifname "odactest0" jump ndsOUT
    }
    chain ndsOUT {
        meta mark & 0x00030000 == 0x00030000 accept
        tcp dport 80 dnat to 10.250.6.1:2050
    }
}
table ip nds_filter {
    chain ndsINP {
        type filter hook input priority -100; policy accept;
        iifname "odactest0" jump ndsRTR
    }
    chain ndsRTR {
        fib daddr type != local counter accept
        icmp type echo-request limit rate 4/second counter accept
        icmp type echo-request counter drop
        tcp dport { 2050, 53, 22, 443, 8443, 2080 } counter accept
        udp dport { 53, 67 } counter accept
        counter reject
    }
    chain nds_allow_INP {
        type filter hook input priority 100; policy accept;
        iifname "odactest0" counter accept
    }
}
table inet fw4 {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state { established, related } accept
        iif "lo" accept
        iifname "odactest0" jump input_odac
    }
    chain input_odac {
        meta nfproto ipv4 tcp dport { 53, 2080, 8443, 2050 } accept
        meta nfproto ipv4 udp dport { 53, 67 } accept
        reject
    }
}
EOF

    PATH="/run/bin:$PATH" sh /run/firewall-include || { echo 'firewall-include failed' >&2; exit 1; }
    nft list chain inet odac_guard input_guard >/dev/null 2>&1 || { echo 'guard table missing after init' >&2; exit 1; }
    nft list chain inet fw4 input_odac | grep -q 'allow guard-verified tproxy' || { echo 'fw4 tproxy rule missing' >&2; exit 1; }
    [ "$AUTHORISED" = 1 ] && "$fw" auth odactest0 aa:bb:cc:dd:ee:02 10.250.6.2 60
    [ "$ONLINE" = 1 ] && "$fw" gate odactest0 online 60
    return 0
}

attempt() {
    label=$1; host=$2; port=$3; expect_proxy=$4; expect_rc=$5
    before=$(accepted_count)
    res=$(client_get "$host" "$port")
    rc=${res%%|*}
    after=$(accepted_count)
    if [ "$after" -gt "$before" ]; then delivered=yes; else delivered=no; fi
    check "$label: delivered to the proxy" "$delivered" "$expect_proxy"
    check "$label: client curl exit code" "$rc" "$expect_rc"
}

echo '=== an unauthenticated client gets captive portal on :80 and is dropped elsewhere ==='
NDS_AUTH=0 AUTHORISED=0 ONLINE=1 build_stack
before=$(accepted_count)
res=$(client_get 198.51.100.1 80)
after=$(accepted_count)
check 'unauth http:80 redirected to portal 2050' "$res" '0|PORTAL_2050'
check 'unauth http:80 not delivered to proxy' "$after" "$before"
attempt 'unauth https:443' 198.51.100.1 443 no 28
attempt 'unauth tcp:8080' 198.51.100.1 8080 no 28
res_ssh=$(client_get 10.250.6.1 22)
check 'unauth router ssh:22 blocked by odac_guard despite ndsRTR' "${res_ssh%%|*}" 28

echo
echo '=== an authorised client while the gate is closed is dropped ==='
NDS_AUTH=1 AUTHORISED=1 ONLINE=0 build_stack
attempt 'gate closed http:80' 198.51.100.1 80 no 28
attempt 'gate closed tcp:8080' 198.51.100.1 8080 no 28

echo
echo '=== an authorised client while the gate is online reaches the proxy on :80, :443, and :8080 ==='
NDS_AUTH=1 AUTHORISED=1 ONLINE=1 build_stack
attempt 'authorised http:80 (captive-portal generate_204 port)' 198.51.100.1 80 yes 0
check 'proxy saw original destination :80' "$(tail -1 "$accepted" | cut -d' ' -f2)" '198.51.100.1:80'
attempt 'authorised https:443' 198.51.100.1 443 yes 0
check 'proxy saw original destination :443' "$(tail -1 "$accepted" | cut -d' ' -f2)" '198.51.100.1:443'
attempt 'authorised tcp:8080' 198.51.100.1 8080 yes 0
check 'proxy saw original destination :8080' "$(tail -1 "$accepted" | cut -d' ' -f2)" '198.51.100.1:8080'

echo
echo '=== upstream portal, private/CGNAT ranges, and router SSH stay blocked when authorised ==='
attempt 'upstream portal :80' 203.0.113.10 80 no 28
attempt 'upstream portal :8080' 203.0.113.10 8080 no 28
attempt 'private range' 10.9.9.9 8080 no 28
attempt 'carrier-grade NAT range' 100.64.1.1 8080 no 28
res_ssh=$(client_get 10.250.6.1 22)
check 'authorised router ssh:22 still blocked by odac_guard' "${res_ssh%%|*}" 28
"$fw" admin_auth odactest0 aa:bb:cc:dd:ee:02 10.250.6.2 60
res_ssh=$(client_get 10.250.6.1 22)
check 'admin_auth grants single-AP router ssh:22 access' "$res_ssh" '0|ROUTER_SSH'
"$fw" auth odactest0 aa:bb:cc:dd:ee:02 10.250.6.2 60
res_ssh=$(client_get 10.250.6.1 22)
check 'normal auth clears prior admin_auth privilege' "${res_ssh%%|*}" 28

echo
echo '=== a forged source address never reaches the proxy ==='
ip netns exec client ip addr add 10.250.6.3/24 dev c0
before=$(accepted_count)
ip netns exec client curl -s --noproxy '*' --interface 10.250.6.3 --max-time 3 -o /dev/null http://198.51.100.1:8080/ >/dev/null 2>&1
rc=$?
after=$(accepted_count)
check 'forged source :8080: not delivered to proxy' "$after" "$before"
check 'forged source :8080: client curl exit code' "$rc" 28
before=$(accepted_count)
forged_http=$(ip netns exec client curl -s --noproxy '*' --interface 10.250.6.3 --max-time 3 http://198.51.100.1:80/ 2>/dev/null)
after=$(accepted_count)
check 'forged source :80: not delivered to proxy' "$after" "$before"
check 'forged source :80: treated as unauthenticated portal redirect' "$forged_http" 'PORTAL_2050'

echo
echo '=== close revokes proxied access immediately even if openNDS mark remains ==='
"$fw" close odactest0
attempt 'after close :80' 198.51.100.1 80 no 28
attempt 'after close :8080' 198.51.100.1 8080 no 28

kill "$proxy_pid" 2>/dev/null
wait "$proxy_pid" 2>/dev/null
echo "# pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
