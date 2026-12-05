#!/bin/bash
# wg-admin-netplan-inline-test.sh - keys.shared is written in the form the tunnel uses for keys.private (inline base64 for
# NetworkManager, a path only for a non-NM tunnel with a path private key); fix-netplan-psk migration; `netplan generate`
# self-check with rollback. wg and netplan are MOCKS on PATH. Never touches /etc or live interfaces.
#     bash tests/wg-admin-netplan-inline-test.sh
#     bash tests/wg-admin-setpsk-test.sh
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
    for k, p in d["peers"].items(): print(k + "\t" + str(p.get("hs", 0)))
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
[[ "$(command -v netplan)" == "$T/bin/netplan" && "$(command -v wg)" == "$T/bin/wg" ]] || { echo "ABORT: netplan/wg mock is not first on PATH"; exit 2; }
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

PRIV=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
# fixture NPKIND: nm-inline | nm-net-renderer | networkd-path | nm-path (path private under NM) | networkd-inline
fixture() {
  case "$1" in
    nm-inline)       R="      renderer: NetworkManager"; P="          private: $PRIV" ;;
    nm-net-renderer) R=""; P="          private: $PRIV" ;;
    networkd-path)   R="      renderer: networkd"; P="          private: /etc/wireguard/wg0.key" ;;
    nm-path)         R="      renderer: NetworkManager"; P="          private: /etc/wireguard/wg0.key" ;;
    networkd-inline) R="      renderer: networkd"; P="          private: $PRIV" ;;
  esac
  { echo "network:"; echo "  version: 2"; [[ "$1" == nm-net-renderer ]] && echo "  renderer: NetworkManager"
    echo "  tunnels:"; echo "    wg0:"; echo "      mode: wireguard"; [[ -n "$R" ]] && echo "$R"
    echo "      keys:"; echo "$P"; echo "      peers:"; echo "      - keys:"; echo "          public: RAWPEER="
    echo "        allowed-ips:"; echo "        - 172.16.0.99/32"; } > "$T/np.yaml"
  chmod 600 "$T/np.yaml"
}
shared_of() { python3 -c "
import yaml,sys
p=yaml.safe_load(open('$T/np.yaml'))['network']['tunnels']['wg0']['peers']
for x in p:
    if x['keys']['public']==sys.argv[1]: print(x['keys'].get('shared',''))" "$1"; }
reset_clients() { rm -rf "$CLIENTS_DIR"; mkdir -p "$CLIENTS_DIR"; echo '{"peers":{}}' > "$MOCKWG"; }
KEYRE='^[A-Za-z0-9+/]{43}=$'
WG_PSK_MODE=required
: > "$T/np.log"; export MOCKNP_LOG="$T/np.log"

for kind in nm-inline nm-net-renderer nm-path networkd-inline; do
  echo "== $kind: new-client + set-psk give INLINE shared"
  reset_clients; fixture $kind
  run verb_new_client alice >/dev/null; run verb_add_config alice laptop --routes tunnel >/dev/null
  APUB="$(<"$CLIENTS_DIR/alice/publickey")"; K="$(<"$CLIENTS_DIR/alice/psk")"
  ok "$kind: new-client persisted keys.shared == the psk content (inline base64)" "$([[ "$(shared_of "$APUB")" == "$K" && "$K" =~ $KEYRE ]] && echo 1)"
  ok "$kind: no path-form shared anywhere" "$(! grep -q 'shared: "\?/' "$T/np.yaml" && echo 1)"
  ok "$kind: netplan file 0600" "$([[ "$(stat -c %a "$T/np.yaml")" == 600 ]] && echo 1)"
  # set-psk on a client created without a PSK
  WG_PSK_MODE=optional; run verb_new_client bob >/dev/null; run verb_add_config bob laptop --routes tunnel >/dev/null; WG_PSK_MODE=required
  BPUB="$(<"$CLIENTS_DIR/bob/publickey")"
  ok "$kind: fixture bob has no shared yet" "$([[ -z "$(shared_of "$BPUB")" ]] && echo 1)"
  out="$(run verb_set_psk bob)"; rc=$?; BK="$(<"$CLIENTS_DIR/bob/psk")"
  ok "$kind: set-psk ok and shared is inline" "$([[ $rc == 0 && "$(shared_of "$BPUB")" == "$BK" && "$BK" =~ $KEYRE ]] && echo 1)"
  run verb_set_psk bob --rotate >/dev/null; BK2="$(<"$CLIENTS_DIR/bob/psk")"
  ok "$kind: set-psk --rotate rewrites the inline key" "$([[ "$BK2" != "$BK" && "$(shared_of "$BPUB")" == "$BK2" ]] && echo 1)"
done

echo "== networkd + path private key: shared stays a PATH"
reset_clients; fixture networkd-path
run verb_new_client alice >/dev/null; run verb_add_config alice laptop --routes tunnel >/dev/null
APUB="$(<"$CLIENTS_DIR/alice/publickey")"
ok "new-client: shared is the psk file path" "$([[ "$(shared_of "$APUB")" == "$CLIENTS_DIR/alice/psk" ]] && echo 1)"
WG_PSK_MODE=optional; run verb_new_client bob >/dev/null; run verb_add_config bob laptop --routes tunnel >/dev/null; WG_PSK_MODE=required
BPUB="$(<"$CLIENTS_DIR/bob/publickey")"; run verb_set_psk bob >/dev/null
ok "set-psk: shared is the psk file path" "$([[ "$(shared_of "$BPUB")" == "$CLIENTS_DIR/bob/psk" ]] && echo 1)"
ok "fix-netplan-psk does not touch a non-NM tunnel" "$([[ "$(j "$(run verb_fix_netplan_psk)" .changed)" == false && "$(shared_of "$BPUB")" == "$CLIENTS_DIR/bob/psk" ]] && echo 1)"

echo "== migration fix-netplan-psk (NM tunnel with path-form shared, as 1.3.1/1.3.2 wrote)"
reset_clients; fixture nm-inline
run verb_new_client alice >/dev/null; run verb_add_config alice laptop --routes tunnel >/dev/null
APUB="$(<"$CLIENTS_DIR/alice/publickey")"; K="$(<"$CLIENTS_DIR/alice/psk")"
python3 - "$T/np.yaml" "$CLIENTS_DIR/alice/psk" <<'PY'
import yaml,sys
p=yaml.safe_load(open(sys.argv[1]))
for x in p['network']['tunnels']['wg0']['peers']:
    if 'shared' in x['keys']: x['keys']['shared']=sys.argv[2]
yaml.safe_dump(p,open(sys.argv[1],'w'))
PY
ok "fixture is path-form" "$([[ "$(shared_of "$APUB")" == "$CLIENTS_DIR/alice/psk" ]] && echo 1)"
out="$(run verb_fix_netplan_psk)"; rc=$?
ok "migration: changed, shared is now the inline key" "$([[ $rc == 0 && "$(j "$out" .changed)" == true && "$(shared_of "$APUB")" == "$K" ]] && echo 1)"
ok "migration: output never prints the key" "$(grep -qF "$K" <<<"$out$(<"$T/stderr")" || echo 1)"
cp "$T/np.yaml" "$T/np.after1"
out="$(run verb_fix_netplan_psk)"
ok "migration idempotent: second run unchanged, file identical" "$([[ "$(j "$out" .changed)" == false ]] && cmp -s "$T/np.yaml" "$T/np.after1" && echo 1)"
ok "migration: raw peer untouched, file 0600" "$([[ -z "$(shared_of RAWPEER=)" && "$(stat -c %a "$T/np.yaml")" == 600 ]] && echo 1)"
# unreadable / invalid psk file: fails, file unchanged
python3 - "$T/np.yaml" <<'PY'
import yaml,sys
p=yaml.safe_load(open(sys.argv[1]))
p['network']['tunnels']['wg0']['peers'][-1]['keys']['shared']='/nonexistent/psk'
yaml.safe_dump(p,open(sys.argv[1],'w'))
PY
cp "$T/np.yaml" "$T/np.bad"
out="$(run verb_fix_netplan_psk)"; rc=$?
ok "migration: missing psk file -> failure, netplan untouched" "$([[ $rc != 0 ]] && cmp -s "$T/np.yaml" "$T/np.bad" && echo 1)"

echo "== key validation"
reset_clients; fixture nm-inline
run verb_new_client alice >/dev/null; run verb_add_config alice laptop --routes tunnel >/dev/null
APUB="$(<"$CLIENTS_DIR/alice/publickey")"; cp "$T/np.yaml" "$T/np.pre"
echo 'not-a-key' > "$T/badpsk"
res="$(netplan_peer "$T/np.yaml" set-psk "$APUB" "" "$T/badpsk" 2>&1)"; rc=$?
ok "invalid key refused, netplan untouched" "$([[ $rc != 0 && "$res" == *base64* ]] && cmp -s "$T/np.yaml" "$T/np.pre" && echo 1)"

echo "== netplan generate self-check: failure rolls back"
ok "generate was run after the earlier writes" "$(grep -qx generate "$T/np.log" && echo 1)"
reset_clients; fixture nm-inline
WG_PSK_MODE=optional; run verb_new_client bob >/dev/null; run verb_add_config bob laptop --routes tunnel >/dev/null; WG_PSK_MODE=required
BPUB="$(<"$CLIENTS_DIR/bob/publickey")"
cp "$T/np.yaml" "$T/np.pre"; cp "$MOCKWG" "$T/wg.pre"; cp "$CLIENTS_DIR/bob/cfg-laptop.conf" "$T/bob.pre"
export MOCKNP_FAIL="$T/np.fail"; : > "$MOCKNP_FAIL"
out="$(run verb_set_psk bob)"; rc=$?
ok "set-psk: generate failure -> error names netplan, nonzero" "$([[ $rc != 0 && "$(j "$out" .error)" == *"netplan generate"* ]] && echo 1)"
ok "set-psk: netplan file, key file, configs and live peer all restored" "$(cmp -s "$T/np.yaml" "$T/np.pre" && [[ ! -e "$CLIENTS_DIR/bob/psk" ]] && cmp -s "$MOCKWG" "$T/wg.pre" && cmp -s "$CLIENTS_DIR/bob/cfg-laptop.conf" "$T/bob.pre" && [[ "$(stat -c %a "$T/np.yaml")" == 600 ]] && echo 1)"
# new-client/add-config path: persist fails, file restored, reported persisted:false
reset_clients; fixture nm-inline; cp "$T/np.yaml" "$T/np.pre"
run verb_new_client carol >/dev/null; out="$(run verb_add_config carol laptop --routes tunnel)"
ok "add-config: generate failure -> persisted false, netplan file restored" "$([[ "$(j "$out" .persisted)" == false ]] && cmp -s "$T/np.yaml" "$T/np.pre" && echo 1)"
ok "add-config: stderr names the failure" "$(grep -q 'netplan generate rejected' "$T/stderr" && echo 1)"
rm -f "$MOCKNP_FAIL"

echo "== inline keys that START with / or + are keys, not paths (1.3.4)"
SK="/$(printf 'Ab1+%.0s' {1..10})Zz"; SK="${SK}=";  PK="+$(printf 'Cd2/%.0s' {1..10})Yy="
[[ "$SK" =~ $KEYRE && "$PK" =~ $KEYRE ]] || { echo "bad fixture keys"; exit 2; }
SECRETS=("$SK" "$PK")
ALLOUT="$T/allout"; : > "$ALLOUT"
slashfix() {  # slashfix RENDERER SHARED-VALUE: tunnel with an inline private key starting with / and one peer with shared=$2
  { echo "network:"; echo "  version: 2"; echo "  tunnels:"; echo "    wg0:"; echo "      mode: wireguard"
    [[ -n "$1" ]] && echo "      renderer: $1"
    echo "      keys:"; echo "        private: \"$SK\""; echo "      peers:"; echo "      - keys:"; echo "          public: PEERPUB1234567890="
    [[ -n "$2" ]] && echo "          shared: \"$2\""
    echo "        allowed-ips:"; echo "        - 172.16.0.99/32"; } > "$T/np.yaml"; chmod 600 "$T/np.yaml"
}
for rend in NetworkManager networkd ""; do
  slashfix "$rend" "$PK"; cp "$T/np.yaml" "$T/np.before"
  out="$(run verb_fix_netplan_psk 2>&1)"; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
  ok "[$rend] inline shared starting with + : migration changed:false, file untouched" "$([[ "$(j "$out" .changed)" == false ]] && cmp -s "$T/np.yaml" "$T/np.before" && echo 1)"
  slashfix "$rend" "$SK"; cp "$T/np.yaml" "$T/np.before"
  out="$(run verb_fix_netplan_psk 2>&1)"; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
  ok "[$rend] inline shared starting with / : migration changed:false (was read as a path), file untouched" "$([[ "$(j "$out" .changed)" == false ]] && cmp -s "$T/np.yaml" "$T/np.before" && echo 1)"
  # generate: inline private key starting with / is NOT a path -> shared stays inline even on networkd
  reset_clients; slashfix "$rend" ""
  out="$(run verb_new_client alice 2>&1)"; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
  out="$(run verb_add_config alice laptop --routes tunnel 2>&1)"; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
  APUB="$(<"$CLIENTS_DIR/alice/publickey")"; K="$(<"$CLIENTS_DIR/alice/psk")"
  ok "[$rend] inline /-private: new-client persists shared as the INLINE key (not the psk path)" "$([[ "$(shared_of "$APUB")" == "$K" ]] && echo 1)"
done

echo "== missing path file: error without the value, nothing printed"
slashfix NetworkManager "/nonexistent/$PK-dir/psk"; cp "$T/np.yaml" "$T/np.before"
out="$(run verb_fix_netplan_psk 2>&1)"; rc=$?; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
ok "migration of a missing path file fails, netplan untouched" "$([[ $rc != 0 ]] && cmp -s "$T/np.yaml" "$T/np.before" && echo 1)"
ok "error does not contain the path value" "$([[ "$out$(<"$T/stderr")" != *nonexistent* ]] && echo 1)"
slashfix NetworkManager "relative/psk"; out="$(run verb_fix_netplan_psk 2>&1)"; rc=$?; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
ok "non-absolute junk value is an error naming no value" "$([[ $rc != 0 && "$out" != *relative* ]] && echo 1)"
slashfix NetworkManager "$T/badpsk-file"; echo 'not-a-key' > "$T/badpsk-file"
out="$(run verb_fix_netplan_psk 2>&1)"; rc=$?; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
ok "path to a bad key file fails without the path or content" "$([[ $rc != 0 && "$out" != *badpsk-file* && "$out" != *not-a-key* ]] && echo 1)"
# netplan generate rejection echoing a secret must be redacted
cat > "$T/bin/netplan" <<'SH'
#!/bin/bash
echo "bad shared key $LEAKKEY in /etc/wireguard/clients/x/psk" >&2; exit 1
SH
export LEAKKEY="$SK"; reset_clients; slashfix NetworkManager ""
run verb_new_client dave >/dev/null 2>&1; out="$(run verb_add_config dave laptop --routes tunnel 2>&1)"; echo "$out$(<"$T/stderr")" >> "$ALLOUT"
ok "generate rejection echoing a key is redacted in stderr" "$(grep -q 'netplan generate rejected' "$T/stderr" && ! grep -qF "$SK" "$T/stderr" && ! grep -q '/etc/wireguard' "$T/stderr" && echo 1)"
ok "the psk key of dave never appears in any output" "$(! grep -qF "$(<"$CLIENTS_DIR/dave/psk")" "$ALLOUT" && echo 1)"
unset LEAKKEY
leak=0; for sec in "${SECRETS[@]}"; do grep -qF "$sec" "$ALLOUT" && leak=1; done
ok "no fixture key value appears in any captured test output" "$([[ $leak == 0 ]] && echo 1)"
echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
