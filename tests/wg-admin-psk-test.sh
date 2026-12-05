#!/bin/bash
# wg-admin-psk-test.sh - WG_PSK=required|optional: new clients get a unique PresharedKey, existing
# peers without one are flagged "not PQ-hardened". Same harness as wg-admin-trash-test.sh: wg-admin
# is SOURCED, state in a temp tree, `wg` is a mock. Never touches /etc/wireguard or live interfaces.
#     bash tests/wg-admin-psk-test.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
[[ $EUID -ne 0 ]] || { echo "run as a normal user"; exit 2; }
mkdir -p "$T/bin" "$T/state/clients"

cat > "$T/bin/wg" <<'PY'
#!/usr/bin/env python3
import base64, json, os, sys
f = os.environ["MOCKWG"]
d = json.load(open(f)) if os.path.exists(f) else {"peers": {}}
a = sys.argv[1:]
def save(): json.dump(d, open(f, "w"))
if a[0] == "genkey": print(base64.b64encode(os.urandom(32)).decode())
elif a[0] == "genpsk": print(base64.b64encode(os.urandom(32)).decode())
elif a[0] == "pubkey": print(base64.b64encode(sys.stdin.read().strip().encode().ljust(32, b"0")[:32]).decode())
elif a[:2] == ["show", "interfaces"]: print("wg0")
elif a[0] == "show" and a[2] == "public-key": print("SERVERPUB=")
elif a[0] == "show" and a[2] == "listen-port": print("51820")
elif a[0] == "show" and a[2] == "peers": print("\n".join(d["peers"]))
elif a[0] == "show" and a[2] == "allowed-ips":
    for k, p in d["peers"].items(): print(k + "\t" + p["aips"])
elif a[0] == "show" and a[2] == "latest-handshakes":
    for k in d["peers"]: print(k + "\t0")
elif a[0] == "set":
    i = 2
    while i < len(a):
        assert a[i] == "peer"; k = a[i+1]; i += 2
        p = d["peers"].setdefault(k, {"psk": "(none)", "aips": "(none)"})
        while i < len(a) and a[i] != "peer":
            o, v = a[i], a[i+1]; i += 2
            if o == "allowed-ips": p["aips"] = v
            elif o == "preshared-key": p["psk"] = open(v).read().strip()
            else: sys.exit("bad opt " + o)
    save()
else: sys.exit("unsupported: " + " ".join(a))
PY
chmod +x "$T/bin/wg"
# MOCK netplan: the real one must never run in a test (it would regenerate the host's /run files).
# `netplan generate` succeeds unless $MOCKNP_FAIL names an existing file (then it prints the NM error, exit 1).
cat > "$T/bin/netplan" <<'SH'
#!/bin/bash
echo "$*" >> "${MOCKNP_LOG:-/dev/null}"
if [[ -n "${MOCKNP_FAIL:-}" && -e "$MOCKNP_FAIL" ]]; then echo "wg0: shared key needs to be base64 encoded when using the NM backend" >&2; exit 1; fi
exit 0
SH
chmod +x "$T/bin/netplan"
export MOCKWG="$T/wg.json" PATH="$T/bin:$PATH"
cat > "$T/np.yaml" <<'Y'
network:
  version: 2
  tunnels:
    wg0:
      mode: wireguard
      peers: []
Y
printf "WG_INTERFACE=wg0\n" > "$T/test.env"; export WG_ADMIN_ENV="$T/test.env"   # never read the host .env
# shellcheck disable=SC1090
source "$HERE/../wg-admin"
set +e
STATE_DIR="$T/state"; CLIENTS_DIR="$STATE_DIR/clients"; LOCK_FILE="$STATE_DIR/.lock"
CONF_FILE="$STATE_DIR/wg-admin.conf"; TRASH_DIR="$STATE_DIR/trash"
IPAM_FILE_DEFAULT="$STATE_DIR/ipam.json"; WG_IF=wg0; TUNNEL_PREFIX=172.16.0; TUNNEL_CIDR=172.16.0.0/24
netplan_file() { printf '%s' "$T/np.yaml"; }
resolve_endpoint() { printf 'vpn.example:51820\tfalse\t51820\n'; }
detect_dns() { echo 1.1.1.1; }
CFG_ERROR=""; export WG_ADMIN_TEST_MODE=1
pass=0; fail=0
ok() { if [[ "$2" == "1" ]]; then pass=$((pass+1)); echo "  PASS  $1"; else fail=$((fail+1)); echo "  FAIL  $1"; fi; }
j() { jq -r "$2" <<<"$1"; }
run() { ( "$@" ) 2>"$T/stderr"; }

echo "== WG_PSK=required (default)"
ok "default mode is required" "$([[ "$WG_PSK_MODE" == required ]] && echo 1)"
run verb_new_client alice >/dev/null; run verb_new_client bob >/dev/null
ok "psk file 0600, 44-char base64" "$([[ "$(stat -c %a "$CLIENTS_DIR/alice/psk")" == 600 && "$(wc -c < "$CLIENTS_DIR/alice/psk")" == 45 ]] && echo 1)"
ok "PSKs are unique per client" "$([[ "$(<"$CLIENTS_DIR/alice/psk")" != "$(<"$CLIENTS_DIR/bob/psk")" ]] && echo 1)"
out="$(run verb_add_config alice laptop --routes tunnel)"; [[ -n "${PSKDEBUG:-}" ]] && cat "$T/stderr" >&2
ok "add-config reports has_psk" "$([[ "$(j "$out" .has_psk)" == true ]] && echo 1)"
ok "client config carries the PresharedKey" "$(grep -q "^PresharedKey = $(<"$CLIENTS_DIR/alice/psk")$" "$CLIENTS_DIR/alice/cfg-laptop.conf" && echo 1)"
ok "config file stays 0600" "$([[ "$(stat -c %a "$CLIENTS_DIR/alice/cfg-laptop.conf")" == 600 ]] && echo 1)"
ok "server peer got the same PSK (wg set preshared-key)" "$(grep -q "$(<"$CLIENTS_DIR/alice/psk")" "$MOCKWG" && echo 1)"
ok "netplan persists keys.shared INLINE (fixture has no keys.private -> unsure -> inline)" "$(grep -q "shared: \"$(<"$CLIENTS_DIR/alice/psk")\"" "$T/np.yaml" && ! grep -q "shared: \"/" "$T/np.yaml" && echo 1)"

echo "== existing client without a PSK is flagged, not changed"
mkdir -p "$CLIENTS_DIR/legacy"; echo priv > "$CLIENTS_DIR/legacy/privatekey"; echo LEGACYPUB= > "$CLIENTS_DIR/legacy/publickey"; echo 172.16.0.50 > "$CLIENTS_DIR/legacy/ip"
out="$(run verb_list)"
ok "list: legacy is not PQ-hardened" "$([[ "$(j "$out" '.clients[]|select(.name=="legacy")|.pq_status')" == "not PQ-hardened" && "$(j "$out" '.clients[]|select(.name=="legacy")|.has_psk')" == false ]] && echo 1)"
ok "list: alice is PQ-hardened" "$([[ "$(j "$out" '.clients[]|select(.name=="alice")|.pq_status')" == "PQ-hardened" ]] && echo 1)"
ok "list: count + mode" "$([[ "$(j "$out" .not_pq_hardened)" == 1 && "$(j "$out" .psk_mode)" == required ]] && echo 1)"
out="$(run verb_add_config legacy laptop --routes tunnel)"
ok "add-config on legacy does not invent a PSK" "$([[ ! -e "$CLIENTS_DIR/legacy/psk" && "$(j "$out" .has_psk)" == false ]] && echo 1)"

echo "== WG_PSK=optional"
WG_PSK_MODE=optional
run verb_new_client carol >/dev/null; run verb_new_client dave --psk >/dev/null
ok "optional: no PSK by default" "$([[ ! -e "$CLIENTS_DIR/carol/psk" ]] && echo 1)"
ok "optional: --psk gives one" "$([[ -s "$CLIENTS_DIR/dave/psk" ]] && echo 1)"

echo "== invalid WG_PSK refused"
CFG[WG_PSK]=maybe
ok "need_config dies on a bad value" "$(( need_config ) >/dev/null 2>&1; [[ $? -ne 0 ]] && echo 1)"
CFG[WG_PSK]=required
echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
