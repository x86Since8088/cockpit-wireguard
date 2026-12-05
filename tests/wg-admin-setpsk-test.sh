#!/bin/bash
# wg-admin-setpsk-test.sh - set-psk: give EXISTING clients a PresharedKey (single, --rotate, --all-idle). Same harness as wg-admin-trash-test.sh: wg-admin
# is SOURCED, state in a temp tree, `wg` is a mock. Never touches /etc/wireguard or live interfaces.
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


WG_PSK_MODE=optional
cat > "$T/np.yaml" <<'Y'
network:
  version: 2
  tunnels:
    wg0:
      mode: wireguard
      peers:
      - keys:
          public: RAWPEER=
        allowed-ips:
        - 172.16.0.99/32
Y
# mock wg derives pubkey from the private key text, so peers are real to it
mk() { run verb_new_client "$1" >/dev/null; run verb_add_config "$1" laptop --routes tunnel >/dev/null; run verb_add_config "$1" phone --routes tunnel >/dev/null; }
mk alice; mk bob; mk carol
APUB="$(<"$CLIENTS_DIR/alice/publickey")"
now="$(date +%s)"
python3 - "$MOCKWG" "$APUB" "$(<"$CLIENTS_DIR/bob/publickey")" "$(<"$CLIENTS_DIR/carol/publickey")" "$now" <<'PY'
import json,sys
f,a,b,c,now=sys.argv[1:]
d=json.load(open(f))
d["peers"][a]["hs"]=0                       # never connected: idle
d["peers"][b]["hs"]=int(now)-40*86400       # 40 days: idle at 30
d["peers"][c]["hs"]=int(now)-86400          # yesterday: active
d["peers"]["RAWPEER="]={"psk":"(none)","aips":"172.16.0.99/32","hs":0}
json.dump(d,open(f,"w"))
PY
cp "$CLIENTS_DIR/alice/cfg-laptop.conf" "$T/alice-laptop.before"
cp "$CLIENTS_DIR/alice/cfg-phone.conf" "$T/alice-phone.before"
ok "fixture client has no PSK" "$([[ ! -e "$CLIENTS_DIR/alice/psk" ]] && ! grep -q PresharedKey "$CLIENTS_DIR/alice/cfg-laptop.conf" && echo 1)"

echo "== set-psk on an existing client"
out="$(run verb_set_psk alice)"; rc=$?
ok "exit 0, JSON says has_psk + both configs" "$([[ $rc == 0 && "$(j "$out" .has_psk)" == true && "$(j "$out" '.configs_updated|sort|join(",")')" == laptop,phone ]] && echo 1)"
K="$(<"$CLIENTS_DIR/alice/psk")"
ok "key file 0600, 44 chars" "$([[ "$(stat -c %a "$CLIENTS_DIR/alice/psk")" == 600 && "$(wc -c < "$CLIENTS_DIR/alice/psk")" == 45 ]] && echo 1)"
ok "key never printed" "$(grep -qF "$K" <<<"$out$(<"$T/stderr")" || echo 1)"
ok "netplan keys.shared set on alice's peer" "$(grep -q "shared: \"$(<"$CLIENTS_DIR/alice/psk")\"" "$T/np.yaml" && echo 1)"
ok "raw netplan peer untouched" "$(python3 -c "
import yaml,sys
p=yaml.safe_load(open('$T/np.yaml'))['network']['tunnels']['wg0']['peers']
r=[x for x in p if x['keys']['public']=='RAWPEER=']
print(1 if len(r)==1 and 'shared' not in r[0]['keys'] and r[0]['allowed-ips']==['172.16.0.99/32'] else '')")"
ok "live peer got the PSK" "$(python3 -c "
import json;d=json.load(open('$MOCKWG'));print(1 if d['peers']['$APUB']['psk']=='$K' and d['peers']['RAWPEER=']['psk']=='(none)' else '')")"
for c in laptop phone; do
  ok "$c: only two lines added (comment + PresharedKey)" "$([[ "$(diff "$T/alice-$c.before" "$CLIENTS_DIR/alice/cfg-$c.conf" | grep -c '^[<>]')" == 2 && "$(diff "$T/alice-$c.before" "$CLIENTS_DIR/alice/cfg-$c.conf" | grep -c '^<')" == 0 ]] && grep -qxF "PresharedKey = $K" "$CLIENTS_DIR/alice/cfg-$c.conf" && echo 1)"
  ok "$c: PresharedKey sits in [Peer] after PublicKey, mode 0600" "$([[ "$(awk '/^\[Peer\]/{p=1} p&&/^PresharedKey/{f=1} END{print f+0}' "$CLIENTS_DIR/alice/cfg-$c.conf")" == 1 && "$(stat -c %a "$CLIENTS_DIR/alice/cfg-$c.conf")" == 600 ]] && echo 1)"
done
out="$(run verb_list)"
ok "list now PQ-hardened" "$([[ "$(j "$out" '.clients[]|select(.name=="alice")|.pq_status')" == "PQ-hardened" ]] && echo 1)"

echo "== refusal without --rotate"
cp "$CLIENTS_DIR/alice/psk" "$T/psk.keep"
out="$(run verb_set_psk alice)"; rc=$?
ok "refused, nonzero, key unchanged" "$([[ $rc != 0 && "$(j "$out" .error)" == *"--rotate"* ]] && cmp -s "$T/psk.keep" "$CLIENTS_DIR/alice/psk" && echo 1)"

echo "== --rotate"
cp "$CLIENTS_DIR/alice/cfg-laptop.conf" "$T/laptop.pre-rotate"
out="$(run verb_set_psk alice --rotate)"; rc=$?
K2="$(<"$CLIENTS_DIR/alice/psk")"
ok "rotate ok, new key differs" "$([[ $rc == 0 && "$(j "$out" .rotated)" == true && "$K2" != "$K" ]] && echo 1)"
ok "configs carry the new key once, old gone" "$([[ "$(grep -c '^PresharedKey' "$CLIENTS_DIR/alice/cfg-laptop.conf")" == 1 ]] && grep -qxF "PresharedKey = $K2" "$CLIENTS_DIR/alice/cfg-laptop.conf" && ! grep -qF "$K" "$CLIENTS_DIR/alice/cfg-laptop.conf" && [[ "$(diff "$T/laptop.pre-rotate" "$CLIENTS_DIR/alice/cfg-laptop.conf" | grep -c '^[<>]')" == 2 ]] && echo 1)"
ok "live peer has the new key" "$(python3 -c "
import json;print(1 if json.load(open('$MOCKWG'))['peers']['$APUB']['psk']=='$K2' else '')")"

echo "== Edy enroll flow after set-psk (agent tunnel)"
gc="$(run verb_get_config alice laptop)"
ok "(a) get-config prints [Peer] PresharedKey" "$([[ "$(j "$gc" .conf)" == *"PresharedKey = $K2"* ]] && echo 1)"
run verb_new_client alice >/dev/null
ok "(b) new-client on an existing client keeps its PSK" "$([[ "$(<"$CLIENTS_DIR/alice/psk")" == "$K2" ]] && echo 1)"
WG_PSK_MODE=required; run verb_new_client alice >/dev/null; WG_PSK_MODE=optional
ok "(b) ... also under WG_PSK=required" "$([[ "$(<"$CLIENTS_DIR/alice/psk")" == "$K2" ]] && echo 1)"
out="$(run verb_add_config alice tablet --routes tunnel)"
ok "(c) add-config after set-psk includes the PSK" "$([[ "$(j "$out" .has_psk)" == true ]] && grep -qxF "PresharedKey = $K2" "$CLIENTS_DIR/alice/cfg-tablet.conf" && echo 1)"
ok "(c) ... and netplan/live still carry it" "$(grep -q "shared: \"$(<"$CLIENTS_DIR/alice/psk")\"" "$T/np.yaml" && python3 -c "
import json;print(1 if json.load(open('$MOCKWG'))['peers']['$APUB']['psk']=='$K2' else '')")"

echo "== --all-idle 30 --dry-run"
cp "$MOCKWG" "$T/wg.before"; cp "$T/np.yaml" "$T/np.before"
out="$(run verb_set_psk --all-idle 30 --dry-run)"; rc=$?
ok "dry run lists only bob (carol active, alice has PSK, raw peer not a client)" "$([[ $rc == 0 && "$(j "$out" '[.results[].name]|join(",")')" == bob && "$(j "$out" .dry_run)" == true && "$(j "$out" '.results[0].status')" == would-change ]] && echo 1)"
ok "dry run changed nothing" "$(cmp -s "$MOCKWG" "$T/wg.before" && cmp -s "$T/np.yaml" "$T/np.before" && [[ ! -e "$CLIENTS_DIR/bob/psk" ]] && echo 1)"

echo "== --all-idle 30"
out="$(run verb_set_psk --all-idle 30)"; rc=$?
ok "bob changed, carol (active) not, raw peer not" "$([[ $rc == 0 && "$(j "$out" .changed)" == 1 && -s "$CLIENTS_DIR/bob/psk" && ! -e "$CLIENTS_DIR/carol/psk" ]] && python3 -c "
import json,sys;d=json.load(open('$MOCKWG'))['peers'];print(1 if d['RAWPEER=']['psk']=='(none)' else '')")"
ok "raw netplan peer still without keys.shared" "$(python3 -c "
import yaml;p=yaml.safe_load(open('$T/np.yaml'))['network']['tunnels']['wg0']['peers']
print(1 if 'shared' not in [x for x in p if x['keys']['public']=='RAWPEER='][0]['keys'] else '')")"
out="$(run verb_set_psk --all-idle 0)"
ok "idle 0 picks up the remaining enabled client (carol), not a client twice" "$([[ "$(j "$out" '[.results[].name]|join(",")')" == carol ]] && echo 1)"
ok "--all-idle rejects NAME/--rotate" "$( (run verb_set_psk --all-idle 5 --rotate >/dev/null; r1=$?; run verb_set_psk x --all-idle 5 >/dev/null; r2=$?; [[ $r1 != 0 && $r2 != 0 ]] && echo 1) )"

echo "== rollback"
mk dave
DP="$(<"$CLIENTS_DIR/dave/publickey")"
for f in "$CLIENTS_DIR"/dave/cfg-*.conf; do cp "$f" "$T/dave-$(basename "$f").before"; done
cp "$T/np.yaml" "$T/np.pre"; cp "$MOCKWG" "$T/wg.pre"
# (1) netplan write fails
real_np="$(declare -f netplan_peer)"
netplan_peer() { echo boom >&2; return 1; }
out="$(run verb_set_psk dave)"; rc=$?
ok "netplan failure: error, no key file, configs/netplan/live untouched" "$([[ $rc != 0 && ! -e "$CLIENTS_DIR/dave/psk" && ! -e "$CLIENTS_DIR/dave/.psk.new" ]] && cmp -s "$T/np.yaml" "$T/np.pre" && cmp -s "$MOCKWG" "$T/wg.pre" && ! grep -q PresharedKey "$CLIENTS_DIR"/dave/cfg-*.conf && echo 1)"
eval "$real_np"
# (2) netplan has no such peer (real failure of the real writer)
python3 - "$T/np.yaml" "$DP" <<'PY'
import yaml,sys
p=yaml.safe_load(open(sys.argv[1]))
w=p['network']['tunnels']['wg0']['peers']
p['network']['tunnels']['wg0']['peers']=[x for x in w if x['keys']['public']!=sys.argv[2]]
yaml.safe_dump(p,open(sys.argv[1],'w'))
PY
cp "$T/np.yaml" "$T/np.pre2"
out="$(run verb_set_psk dave)"; rc=$?
ok "peer missing from netplan: refused, nothing changed" "$([[ $rc != 0 && ! -e "$CLIENTS_DIR/dave/psk" ]] && cmp -s "$T/np.yaml" "$T/np.pre2" && cmp -s "$MOCKWG" "$T/wg.pre" && echo 1)"
cp "$T/np.pre" "$T/np.yaml"
# (3) config step fails after netplan changed: netplan + key restored; rotate keeps old key
run verb_set_psk dave >/dev/null
OLDK="$(<"$CLIENTS_DIR/dave/psk")"; cp "$T/np.yaml" "$T/np.mid"; cp "$MOCKWG" "$T/wg.mid"
cp "$CLIENTS_DIR/dave/cfg-laptop.conf" "$T/dave-laptop.mid"
cfg_set_psk() { return 1; }
out="$(run verb_set_psk dave --rotate)"; rc=$?
ok "config failure on rotate: old key, netplan, configs, live all unchanged" "$([[ $rc != 0 && "$(<"$CLIENTS_DIR/dave/psk")" == "$OLDK" ]] && cmp -s "$T/np.yaml" "$T/np.mid" && cmp -s "$MOCKWG" "$T/wg.mid" && cmp -s "$T/dave-laptop.mid" "$CLIENTS_DIR/dave/cfg-laptop.conf" && echo 1)"
echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
