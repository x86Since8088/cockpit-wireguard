# Changelog

## 1.3.4

- Fix (found live): a value of `keys.shared` / `keys.private` was taken for a file path when it started with `/`, but a base64 WireGuard key can start with `/`. `fix-netplan-psk` then failed with `cannot read the psk file /<the key>`, which PRINTED THE SECRET KEY in `install.sh`/`deploy.sh` output and wg-admin's JSON error. A value is now an inline key exactly when it matches `^[A-Za-z0-9+/]{43}=$`; otherwise it is a path, and only an absolute path to an existing regular file is accepted; anything else is an error that never includes the value. One rule (`classify`) is used by `netplan_peer` and the migration. An inline `keys.private` starting with `/` also no longer makes `new-client`/`set-psk` write a path-form `keys.shared`.
- No secret in output: netplan/psk/set-psk/migration errors name a peer by the first 8 characters of its PUBLIC key at most, never print a key or a path derived from one; `netplan generate` stderr is redacted (keys and paths) before it is reported; an unexpected python exception prints only its class name.
- Tests: inline keys starting with `/` and `+` (NM, networkd, no renderer): migration `changed:false`, generate unaffected; missing/relative/bad path files give errors without the value; all captured output is grepped for the fixture keys.

## 1.3.3

- Fix (urgent): `new-client` (1.3.1, `WG_PSK=required`) and `set-psk` (1.3.2) persisted the PSK in netplan as `keys.shared: /etc/wireguard/clients/<name>/psk`, a file PATH. On a tunnel rendered by NetworkManager (`renderer: NetworkManager`, inline `keys.private`) `netplan generate` rejects that ("shared key needs to be base64 encoded when using the NM backend"), so wg0 broke entirely at the next reboot or `netplan apply`.
- `keys.shared` is now written in the form the tunnel uses for `keys.private`: inline base64 for NetworkManager (and whenever unsure), a path only when `keys.private` is a path AND the renderer is not NetworkManager. The key must match `^[A-Za-z0-9+/]{43}=$` before it is written. The netplan file is replaced atomically (temp file created 0600, `os.replace`) and stays 0600 root.
- Self-check: after every netplan write `wg-admin` runs `netplan generate` (when netplan is installed). If it fails, the previous file is restored and the operation fails like the other failure paths (`set-psk` rolls everything back; `add-config`/`new-client` report `persisted: false`).
- Migration: `wg-admin fix-netplan-psk` converts any existing path-form `keys.shared` on an NM-rendered tunnel to inline (idempotent; prints `{changed, file}`, never the key). `install.sh` runs it when root and netplan are present, so `deploy.sh` covers other hosts. It never runs `netplan apply`.
- Tests: tests/wg-admin-netplan-inline-test.sh (NM inline/network-level/path-private/networkd fixtures, migration + idempotence, mocked `netplan generate` failure rollback); every suite now mocks `netplan` and ignores the host `.env`.

## 1.3.2

- `wg-admin set-psk NAME [--rotate]`: give an EXISTING client a unique PresharedKey. Refuses when it already has one unless `--rotate`. Atomic and ordered: key file (`clients/<name>/psk`, 0600) -> netplan `keys.shared` -> every `cfg-*.conf` gains `PresharedKey` (no other line changes) -> live `wg set ... preshared-key` last; any earlier failure rolls back and leaves the live peer untouched. The key is never printed.
- `wg-admin set-psk --all-idle DAYS [--dry-run]`: the same for every enabled client without a PSK whose peer has had no handshake for DAYS days (never connected counts as idle). Raw netplan/wg peers are never touched.
- Clients list: "Add PSK..." action (inline confirm warning that the device must re-import its config) on clients that show "not PQ-hardened".
- Tests: tests/wg-admin-setpsk-test.sh (incl. the edy agent enroll flow: get-config, new-client and add-config keep/carry the PSK).

## 1.3.1

- Post-quantum hardening: `.env` `WG_PSK=required|optional` (default `required`). New clients get a unique `wg genpsk` PresharedKey written into their configs, applied to the server peer and persisted in netplan (`keys.shared`). `new-client --psk` for optional mode. `list` reports `has_psk`/`pq_status`/`not_pq_hardened`; the UI flags existing peers without a PSK as "not PQ-hardened". README section "Post-quantum encryption"; tests/wg-admin-psk-test.sh.

## 1.3.0

First-run fixes so the plugin installs and looks right on a fresh host for someone other than its author.

- Fix: the Clients list showed "reply not JSON" when `wg-admin` ran under Cockpit's pty, because `jq` coloured its output. Every `jq` call in `wg-admin`, `wg-admin-package` and `wg-policy` now goes through `jq -M`.
- Fix: the IPAM card header rendered `[object Object]` (`ipam-status` returns `pool` as an object). It now shows `CIDR (first - last)`.
- `deploy.sh` checks for `jq`, `wireguard-tools` (`wg`) and `iptables` before copying anything and names the missing package with the install command. The README install section lists the prerequisites and the exact commands.
- The author's LAN is no longer hard-coded. The wg-easy card, the Routing & NAT card, the Services card, the route catalogue, the IPAM scan list and the seeded routing policy are driven by optional `.env` keys that are empty by default (`WG_EASY_CONTAINER`, `WG_EASY_UI`, `WG_EASY_LAN_IP`, `WG_ROUTED_SUBNETS`, `WG_EXTRA_UNITS`, `WG_NM_CONNECTION`, `WG_NET_LAN`, `WG_NET_STATIC`, `WG_NET_LAB`, `WG_NET_EDY_LAB`, `WG_NET_ELT`). An unset card says "not configured". Existing deployed `.env` files keep working: new keys are optional, but a host that relied on the old built-in lan/lab/static networks must now set the `WG_NET_*` keys.
- `.envdefault` and the seeded routing policy default to a generic tunnel pool (`10.8.0.0/24`) and no destinations. Existing `.env` and policy files are never overwritten.
- Windows client files renamed `edt1-*` to `wg-*` (`wg-full.conf`, `wg-split.conf`, install dir `wg-client`) and use documentation addresses; docs and helper text no longer name the author's hosts.
- README: the plugin is not read-only (it adds and removes peers and clients); fixed the description, the stale `payload-1.1.0` path, and the version drift (VERSION, README and CHANGELOG now agree).
- `wg-admin list`: each client now carries `pubkey` (its WireGuard public key, same field name as `new-client`; empty string if the client has none). Additive; existing fields unchanged. Lets edy-proxy-go find a peer by key for revocation.

## 1.2.1

- Fix: the wg-trash-purge.service.in header comment contained a literal placeholder token, which install.sh's unrendered-placeholder check rejected, aborting the install after the payload was linked.

## 1.2.0

- Host peer table: toolbar above the table (Add peer, Set port, status chips
  All/Connected/Stale/Never connected with counts, text filter on key / endpoint /
  allowed IP, "Select all shown", per-row checkboxes, "Remove selected (N)").
  Selection is keyed by public key and survives the 5 s repaint; filters persist
  in localStorage. Selecting while filtered selects only the rows shown.
- Bulk remove opens the confirm modal with the count, the first 10 keys, the exact
  command(s), and "Also delete matching wg-admin clients (persistent)" (default on
  when a peer's /32 matches a client). One `wg-admin` call per 100 peers; the
  Clients list refreshes through the shared mutation queue.
- Clients section: the same toolbar, filter (All/Enabled/Disabled/No configs),
  select-all-shown and "Delete selected (N)", using one multi-name `del-client`.
- `wg-admin del-client` accepts several names (one lock, one netplan rewrite,
  per-name JSON results; single-name output unchanged apart from `trash_id`).
- 30-day undelete: deletes move data to `/etc/wireguard/trash` instead of shredding;
  new verbs `peer-remove`, `trash-list`, `restore`, `trash-purge`; trashed client
  IPs stay reserved (`ipam-status` `held`); "Recently deleted" panels with bulk
  Restore / Delete permanently; optional `wg-trash-purge.timer` (not auto-enabled).
- Host peer removal now goes through `wg-admin peer-remove` (snapshot first, still
  runtime-only).

## 1.1.4

- Work around a Cockpit 360 bridge file-descriptor leak: every non-pty `cockpit.spawn` left 1-2 pipe fds open in the privileged bridge, which hit its 1024-fd limit after a few minutes of polling and then failed every command with `internal-error`. All spawns now use `pty: true` (measured: 0 fds leaked), with stderr and exit status carried back as marker lines so error classification is unchanged.
- The host dashboard poll is one combined spawn instead of six (slow poll: one instead of four).
- New guard test `tests/unit/no-leaky-spawn-test.js` fails on any spawn without `pty: true`.

## 1.1.3 - 2026-11-12

Fixes the dashboard errors seen after deleting many peers/clients rapidly.

- `wireguard.js`: a forced `poll(true)` (issued after "Remove peer" etc.) was
  silently dropped while the 5s auto-poll was in flight, so the pre-removal
  snapshot repainted removed peers. A forced poll arriving mid-flight now sets
  a pending flag and exactly one trailing forced poll runs afterwards; the
  superseded snapshot is not painted, and collect results carry a poll
  generation so only the newest is applied.
- `wgclient.js`: all mutations (del-client, del-config, new-client, add-config,
  routing-set, ipam-*) share one client-side queue, so at most one wg-admin
  mutation is in flight (no more N concurrent privileged spawns timing out on
  wg-admin's flock). Queued rows show "Queued..."/"Deleting..."; the per-key
  double-click guard is kept.
- `refresh()` is single-flight with trailing coalescing and a generation
  counter: a stale `list` can no longer repaint deleted clients, and one
  refresh runs after the queue drains instead of one per mutation.
- A burst reports one aggregated notice ("Deleted 7 clients", or which changes
  failed) instead of last-writer-wins. Deleted clients/configs disappear from
  the list immediately on success.
- Transient faults (wg-admin lock timeout, Cockpit terminated/timeout/
  disconnected/internal-error) no longer raise the blocking gate; only genuine
  privilege / missing-helper faults do. Transient faults show as notices.
- Tests: new section 9 in `tests/unit/wgclient-render-test.js` and
  `tests/unit/wireguard-poll-test.js`.

## 1.1.2 - 2026-09-18

The client-config QR code is now a real scannable bitmap instead of terminal
text art, so a phone camera can read it straight off the page.

- `wg-admin get-config … --qr` returns `qr` as a `data:image/png;base64,…` URL.
  It runs `qrencode -t PNG -o - -s 6 -m 2` and base64-encodes the bytes; the
  pipeline forces `pipefail` on inside its own subshell so `qrencode`'s exit is
  what fails the step, not `base64`'s (which stays 0 on empty input). The `--qr`
  flag and the `qr` field name are unchanged; only the value's shape changed.
- `wgclient.js` renders the QR with `<img class="wgc-qr" src="<data url>">`
  instead of a `<pre>` of text art. The `--qr` fetch flow and the Show/Hide QR
  button are untouched.
- `wireguard.css` restyles `.wgc-qr` for an image: a centered white-padded block
  with a sensible max width and `image-rendering: pixelated` so the modules stay
  crisp when the bitmap is scaled.
- CONTRACT.md and the headless render test track the new shape; the test now
  asserts the viewer paints an `<img>` whose `src` is the helper's PNG data URL.

## 1.1.1 - 2026-09-07

Install classification is now decided by LAYOUT, not by a development-root path
prefix, and this plugin was deployed to its real install path on edt1.

- `install.sh` decides dev vs deployed by asking whether its own directory is
  what a sibling `payload` symlink resolves to. The old test compared `$SRC`
  against a hardcoded development root and got a checkout sitting ANYWHERE ELSE
  wrong: such a checkout classified itself `deployed`, so it skipped the
  group-writable warning, wrote INSTALL_KIND=deployed for a host that was not
  self-sustaining, and dropped "the checkout is not touched" from
  `--uninstall`. Reproduced before the change and confirmed fixed after.
- Because that literal is gone, pre-flight check 9 now scans `install.sh`
  itself. The carve-out that exempted it is removed. Both of the check's own
  patterns are split so the scanner cannot match itself; the string it searches
  for is unchanged, so nothing is weakened.
- `owned_by_us` recognises a dev link by `$SRC` rather than by "anywhere
  under the development root", which is tighter: it no longer adopts a link
  belonging to a different checkout of the same project.
- The uninstall notice and the dev warning ask the LINK TARGET's layout, so
  they stay correct when the deployed installer tears down links a dev install
  made.
- The self-sustaining assertion is stated positively: every link must resolve
  INSIDE the install path, rather than merely "not into the development share".
  That needs no path literal and is strictly stronger - a link into any other
  foreign tree fails it too. Unit paths must be inside the install path or on an
  FHS system prefix, so `ExecStart=/bin/sh -c ...` stays legal.
- wg-admin, wg-admin-package, wg-policy and wg-policy-watch are installed by the
  installer that declares them; deployed and verified on edt1.
A recursive grep of the deployed tree for the development root or the retired
checkout path now returns nothing at all.
