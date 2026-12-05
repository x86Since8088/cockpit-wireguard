# cockpit-wireguard todo

Open work. Update in the same PR as the change.

## Open

- `wg-admin` still hard-reserves tunnel octet `.11` (`RESERVED_OCTETS=(1 11)`, the author's laptop peer). Make it a `WG_RESERVED_OCTETS` setting or drop it.
- `wg-admin` routing persistence writes a drop-in for a unit named `wg-lan-nat.service` (the author's NAT unit). On a host without it the drop-in has nothing to extend; make the unit name a `.env` key (`WG_NAT_UNIT`) and skip the drop-in when empty.
- The Windows client scripts (`windows-client/`, `deploy.ps1`) were renamed and genericized in 1.3.0 but not re-tested on Windows.
- Test the `cfg` probe section in `wireguard.js` against a deployed `.env` that has quoted values.

## Done

- 1.3.4: inline-vs-path decision for `keys.shared`/`keys.private` uses the key regex, not a leading `/`; no secret or key-derived path in any netplan/psk/migration error or install output. Open: hosts must be deployed; a host whose migration failed with the old message should be re-run (`wg-admin fix-netplan-psk`) and its old install/deploy logs treated as leaking that key (rotate with `set-psk --rotate`).
- 1.3.3: PSK `keys.shared` written inline for NM-rendered tunnels (the 1.3.1/1.3.2 path form broke `netplan generate`), `netplan generate` self-check with rollback, `wg-admin fix-netplan-psk` migration run by `install.sh`. Open: hosts must be deployed (install.sh runs the migration); the self-check regenerates /run on every netplan write by design; `peer-remove`/`del-client` rewrites are also self-checked now.
- 1.3.2: `set-psk` (single, `--rotate`, `--all-idle DAYS [--dry-run]`) and the "Add PSK..." UI action for existing clients. Not done: no UI for `--all-idle`; edge case - a client with no live peer cannot get a PSK (add-config first).
- 1.3.0: first-run fixes (jq colour under a pty, IPAM `[object Object]`, prerequisite check, configurable networks, README accuracy, version drift).
