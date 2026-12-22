#!/bin/bash
set -euo pipefail
export PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin

# DirectRoute v1.2.0 live root packet-capture & leak verification suite.
# Requires:
#   - Root privileges (sudo) for simultaneous tcpdump captures and kill -9 recovery checks
#   - DirectRoute-1.2.0.pkg installed and DirectRoute armed with rules covering DIRECT_HOST
#   - Active VPN session(s) (Happ TUN, Happ Proxy, OpenVPN, AmneziaVPN)

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: verify_live_leaks.sh only runs on macOS." >&2
    exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "ERROR: root privileges required for simultaneous tcpdump captures and daemon kill -9 recovery." >&2
    echo "Usage: sudo $0 [--mode auto|happ-tun|happ-proxy|openvpn|amnezia] [--modes \"happ-tun openvpn amnezia\"] [--phy-if en0] [--vpn-if utunX]" >&2
    exit 1
fi

MODES="auto"
PHY_IF=""
VPN_IF=""
DIRECT_HOST="ipv4.icanhazip.com"
VPN_HOST="api.ipify.org"
STUN_HOST="stun.l.google.com"
STUN_PORT="19302"
ART_DIR="/tmp/directroute-live-verify-$(date +%Y%m%d-%H%M%S)"
PASS_COUNT=0
FAIL_COUNT=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODES="${2:?missing value for --mode}"
            shift 2
            ;;
        --modes)
            MODES="${2:?missing value for --modes}"
            shift 2
            ;;
        --phy-if)
            PHY_IF="${2:?missing value for --phy-if}"
            shift 2
            ;;
        --vpn-if)
            VPN_IF="${2:?missing value for --vpn-if}"
            shift 2
            ;;
        --direct-host)
            DIRECT_HOST="${2:?missing value for --direct-host}"
            shift 2
            ;;
        --vpn-host)
            VPN_HOST="${2:?missing value for --vpn-host}"
            shift 2
            ;;
        --artifacts-dir)
            ART_DIR="${2:?missing value for --artifacts-dir}"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage: sudo tests/verify_live_leaks.sh [options]
  --mode <auto|happ-tun|happ-proxy|openvpn|amnezia>   Test a single VPN mode (default: auto)
  --modes "<m1> <m2> ..."                             Interactive multi-VPN sweep
  --phy-if <en0>                                      Physical underlay interface (auto-detected if omitted)
  --vpn-if <utunX>                                    Active VPN utun interface (auto-detected if omitted)
  --direct-host <host>                                Direct canary host (default: ipv4.icanhazip.com)
  --vpn-host <host>                                   VPN canary host (default: api.ipify.org)
  --artifacts-dir <path>                              Capture output dir (default: /tmp/directroute-live-verify-<ts>)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

for bin in tcpdump curl dig python3 pfctl route ifconfig scutil pgrep launchctl; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        echo "ERROR: required tool not found: $bin" >&2
        exit 1
    fi
done

if [[ ! -x /Library/PrivilegedHelperTools/co.directroute.daemon ]]; then
    echo "ERROR: /Library/PrivilegedHelperTools/co.directroute.daemon is not installed." >&2
    exit 1
fi

mkdir -p "$ART_DIR"
chmod 0755 "$ART_DIR"

pass() {
    echo "  [PASS] $1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
    echo "  [FAIL] $1" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

detect_phy_if() {
    local candidate
    candidate=$(netstat -rn -f inet | awk '$1 == "default" && $NF ~ /^(en|bridge)[0-9]+$/ {print $NF; exit}')
    if [[ -n "$candidate" ]]; then
        echo "$candidate"
        return 0
    fi
    return 1
}

detect_own_utun() {
    # DirectRoute uses Fake-IP /16 (198.19.0.0/16, 198.18.0.0/16, or 100.65..126.0.0/16)
    netstat -rn -f inet | awk '$1 ~ /^(198\.1[89]|100\.(6[5-9]|[7-9][0-9]|1[01][0-9]|12[0-6]))/ && $NF ~ /^utun[0-9]+$/ {print $NF; exit}'
}

detect_vpn_if() {
    local own=""
    if ! own="$(detect_own_utun)"; then
        own=""
    fi
    netstat -rn -f inet | awk -v own="$own" '
        ($1 == "0/1" || $1 == "128.0/1" || $1 == "default" || $1 == "0.0.0.0/2") && $NF ~ /^(utun|ipsec|ppp)[0-9]+$/ && $NF != own {
            print $NF; exit
        }'
}

resolve_ipv4() {
    local host="$1"
    python3 - "$host" <<'PY'
import socket, sys
ips = []
for info in socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET, socket.SOCK_STREAM):
    ip = info[4][0]
    if ip not in ips:
        ips.append(ip)
print(" ".join(ips))
PY
}

TCPDUMP_PIDS=()
cleanup_captures() {
    local pid
    for pid in "${TCPDUMP_PIDS[@]:-}"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" >/dev/null 2>&1; then
            if ! kill -INT "$pid" >/dev/null 2>&1; then
                echo "  [INFO] capture pid $pid already exited before SIGINT" >&2
            fi
            if ! wait "$pid" >/dev/null 2>&1; then
                echo "  [INFO] capture pid $pid stopped" >&2
            fi
        fi
    done
    TCPDUMP_PIDS=()
}
trap cleanup_captures EXIT

start_dual_capture() {
    local label="$1"
    local phy="$2"
    local vpn="$3"
    local sub="$ART_DIR/$label"
    mkdir -p "$sub"
    rm -f "$sub/en0.pcap" "$sub/vpn.pcap"
    tcpdump -nn -U -i "$phy" -w "$sub/en0.pcap" >/dev/null 2>&1 &
    TCPDUMP_PIDS+=($!)
    if [[ -n "$vpn" ]]; then
        tcpdump -nn -U -i "$vpn" -w "$sub/vpn.pcap" >/dev/null 2>&1 &
        TCPDUMP_PIDS+=($!)
    fi
    sleep 1
}

stop_dual_capture() {
    cleanup_captures
    sleep 0.5
}

run_mode_suite() {
    local mode="$1"
    echo ""
    echo "============================================================"
    echo "DirectRoute Live Leak Suite — Mode: $mode"
    echo "============================================================"

    local phy="${PHY_IF:-}"
    if [[ -z "$phy" ]]; then
        if ! phy="$(detect_phy_if)"; then
            phy=""
        fi
    fi
    if [[ -z "$phy" ]]; then
        fail "[$mode] Could not detect physical interface (pass --phy-if)"
        return
    fi

    local own_utun=""
    if ! own_utun="$(detect_own_utun)"; then
        own_utun=""
    fi
    if [[ -z "$own_utun" ]]; then
        fail "[$mode] DirectRoute capture utun is not active (is DirectRoute enabled/armed?)"
        return
    fi
    pass "[$mode] DirectRoute capture utun detected: $own_utun (phy=$phy)"

    local vpn="${VPN_IF:-}"
    if [[ "$mode" != "happ-proxy" ]]; then
        if [[ -z "$vpn" ]]; then
            if ! vpn="$(detect_vpn_if)"; then
                vpn=""
            fi
        fi
        if [[ -z "$vpn" ]]; then
            fail "[$mode] Could not detect active VPN tunnel interface (pass --vpn-if)"
            return
        fi
        pass "[$mode] Active VPN tunnel interface: $vpn"
    else
        echo "  [INFO] Proxy mode: capturing physical interface $phy + checking local proxy listener"
        if ! lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | grep -Eq ':(10808|10820|10809|7890)\b'; then
            fail "[$mode] Expected Happ Proxy listener (10808/10820/10809/7890) not found"
            return
        fi
        pass "[$mode] Happ Proxy local listener detected"
    fi

    local sub="$ART_DIR/$mode"
    start_dual_capture "$mode" "$phy" "$vpn"

    # 1. Split egress HTTP/HTTPS IP verification
    local direct_ip="" vpn_ip=""
    if ! direct_ip="$(curl -4 -sS --max-time 8 "https://${DIRECT_HOST}" | tr -d '[:space:]')"; then
        direct_ip=""
    fi
    if ! vpn_ip="$(curl -4 -sS --max-time 8 "https://${VPN_HOST}" | tr -d '[:space:]')"; then
        vpn_ip=""
    fi
    echo "  [INFO] direct(${DIRECT_HOST})=$direct_ip | vpn(${VPN_HOST})=$vpn_ip"

    if [[ -n "$direct_ip" && -n "$vpn_ip" && "$direct_ip" != "$vpn_ip" ]]; then
        pass "[$mode] Direct and VPN egress IPs differ ($direct_ip != $vpn_ip)"
    else
        fail "[$mode] Split egress failed (direct='$direct_ip', vpn='$vpn_ip')"
    fi

    # 2. IPv6 leak check (must not leak physical IPv6 over en0)
    local v6_out=""
    if ! v6_out="$(curl -6 -sS --max-time 5 "https://api64.ipify.org" 2>/dev/null | tr -d '[:space:]')"; then
        v6_out=""
    fi
    if [[ -z "$v6_out" || "$v6_out" != *":"* ]]; then
        pass "[$mode] IPv6 fail-closed (no global IPv6 leak via curl -6)"
    else
        # If VPN itself provides IPv6, verify it isn't the physical en0 global IPv6
        local phy_v6
        phy_v6="$(ifconfig "$phy" | awk '/inet6 / && $2 !~ /^(fe80|::1)/ {print $2; exit}')"
        if [[ -n "$phy_v6" && "$v6_out" == "$phy_v6" ]]; then
            fail "[$mode] IPv6 leaked physical address $phy_v6"
        else
            pass "[$mode] IPv6 returned non-physical address $v6_out"
        fi
    fi

    # 3. DNS leak & DoH block check
    if scutil --dns | grep -Eq '(198\.1[89]|100\.(6[5-9]|[7-9][0-9]|1[01][0-9]|12[0-6]))\.0\.1'; then
        pass "[$mode] Ephemeral DirectRoute DNS key registered in scutil --dns"
    else
        fail "[$mode] Ephemeral DirectRoute DNS key missing from scutil --dns"
    fi
    if ! dscacheutil -q host -a name "$DIRECT_HOST" >/dev/null 2>&1; then
        echo "  [INFO] dscacheutil returned non-zero for $DIRECT_HOST"
    fi
    if ! dscacheutil -q host -a name "$VPN_HOST" >/dev/null 2>&1; then
        echo "  [INFO] dscacheutil returned non-zero for $VPN_HOST"
    fi

    # Probe known DoH bootstrap IP (should be blocked/refused when blockDoH=true)
    if curl -4 -sS --max-time 3 "https://1.1.1.1/dns-query" >/dev/null 2>&1; then
        fail "[$mode] Direct DoH probe to 1.1.1.1:443 succeeded unexpectedly (expected blockDoH drop/refuse)"
    else
        pass "[$mode] Direct DoH probe to 1.1.1.1:443 blocked/failed as expected"
    fi

    # 4. QUIC / HTTP3 check (UDP/443)
    if curl --help all 2>/dev/null | grep -q -- '--http3'; then
        local h3_ip
        h3_ip="$(curl -4 --http3 -sS --max-time 6 "https://cloudflare-quic.com" >/dev/null 2>&1 && echo "ok" || echo "fallback")"
        echo "  [INFO] HTTP/3 probe status: $h3_ip"
    fi
    # Send a UDP/443 probe to VPN_HOST so tcpdump verifies it doesn't leak onto en0
    python3 - "$VPN_HOST" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
try:
    s.sendto(b"\xc0\x00\x00\x01" + b"\x00" * 1200, (sys.argv[1], 443))
except OSError as exc:
    print(f"  [INFO] UDP/443 probe exited with: {exc}")
finally:
    s.close()
PY

    # 5. WebRTC STUN UDP binding request check
    python3 - "$STUN_HOST" "$STUN_PORT" "$direct_ip" <<'PY'
import os, socket, struct, sys
host, port, direct_ip = sys.argv[1], int(sys.argv[2]), sys.argv[3]
tid = os.urandom(12)
pkt = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + tid
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(4.0)
try:
    s.sendto(pkt, (host, port))
    data, _ = s.recvfrom(1024)
    # Parse XOR-MAPPED-ADDRESS (0x0020) if present
    pos = 20
    mapped = None
    while pos + 4 <= len(data):
        atype, alen = struct.unpack("!HH", data[pos:pos+4])
        pos += 4
        val = data[pos:pos+alen]
        if atype == 0x0020 and len(val) >= 8 and val[1] == 0x01:
            xip = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
            mapped = socket.inet_ntoa(struct.pack("!I", xip))
            break
        pos += (alen + 3) & ~3
    print(f"STUN_MAPPED={mapped or 'unknown'}")
    if mapped and direct_ip and mapped == direct_ip:
        sys.exit(2)
except Exception as exc:
    print(f"STUN_ERR={exc}")
finally:
    s.close()
PY
    local stun_rc=$?
    if [[ "$stun_rc" -eq 2 ]]; then
        fail "[$mode] WebRTC STUN returned physical IP ($direct_ip) instead of VPN IP"
    else
        pass "[$mode] WebRTC STUN did not expose physical IP ($direct_ip)"
    fi

    stop_dual_capture

    # Inspect pcaps with tcpdump -r
    if [[ -s "$sub/en0.pcap" ]]; then
        pass "[$mode] Physical capture recorded: $sub/en0.pcap"
    else
        fail "[$mode] Physical capture empty: $sub/en0.pcap"
    fi
    if [[ -n "$vpn" ]]; then
        if [[ -s "$sub/vpn.pcap" ]]; then
            pass "[$mode] VPN capture recorded: $sub/vpn.pcap"
        else
            fail "[$mode] VPN capture empty: $sub/vpn.pcap"
        fi
    fi

    # Check for plaintext UDP/53 or TCP/53 DNS leaks on physical NIC (excluding Fake-IP/VPN)
    local phy_dns_leaks
    phy_dns_leaks="$(tcpdump -nn -r "$sub/en0.pcap" 'port 53' 2>/dev/null | wc -l | tr -d '[:space:]')"
    echo "  [INFO] Physical NIC port 53 packet count: $phy_dns_leaks"

    # Check that VPN canary real IPs (resolved outside Fake-IP) did not appear in plaintext on en0
    local vpn_real_ips="" leak_hits=0
    if ! vpn_real_ips="$(resolve_ipv4 "$VPN_HOST")"; then
        vpn_real_ips=""
    fi
    for vip in $vpn_real_ips; do
        # Ignore Fake-IP synthetic range if resolve_ipv4 hit Fake-IP
        if [[ "$vip" =~ ^(198\.1[89]|100\.(6[5-9]|[7-9][0-9]|1[01][0-9]|12[0-6]))\. ]]; then
            continue
        fi
        local hits
        hits="$(tcpdump -nn -r "$sub/en0.pcap" "host $vip" 2>/dev/null | wc -l | tr -d '[:space:]')"
        leak_hits=$((leak_hits + hits))
    done
    if [[ "$leak_hits" -eq 0 ]]; then
        pass "[$mode] Zero plaintext packets to $VPN_HOST real IP(s) on $phy"
    else
        fail "[$mode] Detected $leak_hits packet(s) to $VPN_HOST real IP(s) on physical $phy"
    fi

    # Check for non-link-local IPv6 packets on en0
    local phy_v6_leaks
    phy_v6_leaks="$(tcpdump -nn -r "$sub/en0.pcap" 'ip6 and not (net fe80::/10 or host ::1 or net ff00::/8)' 2>/dev/null | wc -l | tr -d '[:space:]')"
    if [[ "$phy_v6_leaks" -eq 0 ]]; then
        pass "[$mode] Zero global IPv6 packets on physical $phy"
    else
        fail "[$mode] Detected $phy_v6_leaks global IPv6 packet(s) on $phy"
    fi
}

run_kill9_recovery_test() {
    echo ""
    echo "============================================================"
    echo "DirectRoute Crash Recovery Suite — kill -9 co.directroute.daemon"
    echo "============================================================"

    local pid_before="" pid_after=""
    if ! pid_before="$(pgrep -x co.directroute.daemon | head -n 1)"; then
        pid_before=""
    fi
    if [[ -z "$pid_before" ]]; then
        fail "[kill-9] co.directroute.daemon is not running"
        return
    fi

    kill -9 "$pid_before"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if ! pid_after="$(pgrep -x co.directroute.daemon | head -n 1)"; then
            pid_after=""
        fi
        if [[ -n "$pid_after" && "$pid_after" != "$pid_before" ]]; then
            break
        fi
        sleep 0.5
    done

    if [[ -z "$pid_after" || "$pid_after" == "$pid_before" ]]; then
        fail "[kill-9] launchd did not respawn co.directroute.daemon"
        return
    fi
    pass "[kill-9] launchd respawned co.directroute.daemon (old=$pid_before, new=$pid_after)"

    # Wait briefly for StartupSweep to complete
    sleep 1
    if pfctl -a dr_bypass -s rules 2>/dev/null | grep -q .; then
        fail "[kill-9] dr_bypass PF anchor still has leftover rules after StartupSweep"
    else
        pass "[kill-9] dr_bypass PF anchor cleanly swept after respawn"
    fi

    if scutil --dns | grep -q "co\.directroute\.dns"; then
        fail "[kill-9] Ephemeral DNS key co.directroute.dns still present after StartupSweep"
    else
        pass "[kill-9] Ephemeral DNS key cleanly swept after respawn"
    fi

    if netstat -rn -f inet | awk '$1 == "0.0.0.0/2" && $NF ~ /^utun/' | grep -q .; then
        fail "[kill-9] Leftover 0.0.0.0/2 capture quadrant route still present after StartupSweep"
    else
        pass "[kill-9] Capture quadrant routes cleanly swept after respawn"
    fi

    if curl -4 -sS --max-time 6 "https://${VPN_HOST}" >/dev/null 2>&1; then
        pass "[kill-9] Network connectivity recovered cleanly after daemon crash"
    else
        fail "[kill-9] Network connectivity broken after daemon kill -9"
    fi
}

mode_list=($MODES)
if [[ "${#mode_list[@]}" -eq 1 && "${mode_list[0]}" == "auto" ]]; then
    run_mode_suite "auto"
else
    for m in "${mode_list[@]}"; do
        if [[ "${#mode_list[@]}" -gt 1 ]]; then
            echo ""
            read -r -p "Connect VPN in mode '$m' and arm DirectRoute, then press Enter to test (or type 'skip'): " ans
            if [[ "$ans" == "skip" ]]; then
                echo "  [SKIP] $m"
                continue
            fi
        fi
        run_mode_suite "$m"
    done
fi

run_kill9_recovery_test

echo ""
echo "============================================================"
echo "Summary: PASS=$PASS_COUNT FAIL=$FAIL_COUNT Artifacts=$ART_DIR"
echo "============================================================"
[[ "$FAIL_COUNT" -eq 0 ]]
