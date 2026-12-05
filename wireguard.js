/*
 * cockpit-wireguard - read-only live view of this host's WireGuard state.
 *
 * Deliberately dependency-free: plain DOM + cockpit.js. No build step, no
 * framework, no bundler, no vendored assets.
 *
 * SECRET HANDLING
 * ---------------
 * `wg show all dump` prints the interface PRIVATE KEY (field 2 of an interface
 * line, after the interface name) and each peer's PRE-SHARED KEY (field 3 of a
 * peer line). Neither belongs in a web page. Rather than fetch them and filter
 * in the browser, every dump is piped through awk on the host, so the secrets
 * never cross the Cockpit channel at all. The parser additionally refuses to
 * read those field indices, so a change to the awk program cannot silently
 * leak them into the DOM.
 *
 * PRIVILEGE
 * ---------
 * Everything runs with { superuser: "try" }. With Cockpit's administrative
 * access enabled the full picture is available; without it the page still
 * renders interface names, addresses, link state, NetworkManager connections,
 * systemd unit states and net.ipv4.ip_forward, and says plainly which panels
 * need root and why.
 *
 * THIS PAGE ISSUES NO STATE-CHANGING COMMAND OF ANY KIND.
 */

(function () {
    "use strict";

    /* ------------------------------------------------------------------ *
     * Theme
     *
     * The Cockpit shell stores the choice in localStorage["shell:style"]
     * (auto|light|dark) and marks dark mode with pf-v6-theme-dark on <html>.
     * Mirror that onto our own classes so the stylesheet needs no knowledge
     * of PatternFly.
     * ------------------------------------------------------------------ */

    function prefersDark() {
        return !!(window.matchMedia &&
                  window.matchMedia("(prefers-color-scheme: dark)").matches);
    }

    function applyTheme() {
        var root = document.documentElement;
        var dark;
        try {
            var pref = window.localStorage.getItem("shell:style") || "auto";
            dark = (pref === "dark") ? true : (pref === "light") ? false : prefersDark();
        } catch (e) {
            dark = prefersDark();          /* localStorage can throw when blocked */
        }
        if (root.classList.contains("pf-v6-theme-dark"))
            dark = true;                   /* shell already decided for this frame */
        root.classList.toggle("wg-dark", dark);
        root.classList.toggle("wg-light", !dark);
    }

    applyTheme();
    window.addEventListener("storage", function (ev) {
        if (!ev || ev.key === null || ev.key === "shell:style")
            applyTheme();
    });
    if (window.matchMedia) {
        var mq = window.matchMedia("(prefers-color-scheme: dark)");
        if (mq.addEventListener) mq.addEventListener("change", applyTheme);
        else if (mq.addListener) mq.addListener(applyTheme);
    }

    /* ------------------------------------------------------------------ *
     * Configuration
     * ------------------------------------------------------------------ */

    var STALE_SECS = 180;        /* handshake older than this counts as stale  */
    var FAST_MS    = 5000;       /* live poll interval                         */
    var SLOW_EVERY = 5;          /* refresh slow-moving data every N ticks     */

    /*
     * Site settings. NOTHING about the host's LAN is assumed here: the optional
     * values (wg-easy container, its UI, routed subnets, extra units, NM
     * connection) come from the deployed .env and are EMPTY unless the operator
     * set them. The probe below reads them (section "cfg"); the cards that need
     * a value say "not configured" while it is empty.
     *
     * CFG_SH defines a shell function cfg KEY that prints KEY's value from the
     * .env named by /etc/cockpit-wireguard/install.conf (both world-readable).
     * Values reach the shell only as "$c"-style quoted expansions, never eval.
     */
    var CFG_SH = "E=$(sed -n 's/^ENV_FILE=//p' /etc/cockpit-wireguard/install.conf 2>/dev/null | head -n1); " +
                 "cfg() { [ -r \"$E\" ] && sed -n \"s/^$1=//p\" \"$E\" | head -n1 | sed 's/^\"\\(.*\\)\"$/\\1/'; true; }; ";

    var CFG_KEYS = ["WG_INTERFACE", "WG_EASY_CONTAINER", "WG_EASY_UI", "WG_EASY_LAN_IP",
                    "WG_ROUTED_SUBNETS", "WG_EXTRA_UNITS", "WG_NM_CONNECTION"];

    var EASY_CONTAINER = "";      /* filled from the "cfg" section */
    var EASY_UI        = "";
    var NM_CONNECTION  = "";

    /*
     * Capture the dump, propagate wg's exit status (a bare pipeline would
     * report awk's success and silently hide "Operation not permitted"), then
     * strip both secrets before the bytes leave the host.
     *
     * String.raw keeps the shell and awk quoting readable. Neither string
     * below contains a ${ sequence, so template interpolation cannot fire.
     */
    var DUMP_TAIL = String.raw`) || exit $?; printf '%s\n' "$o" | awk -F'\t' 'BEGIN{OFS="\t"} NF==5{$2="(hidden)"} NF==9 && $3!="(none)"{$3="(set)"} {print}'`;

    /*
     * The NAT probe must not fail as a unit: net.ipv4.ip_forward is world
     * readable and worth showing even when iptables is not. Each section
     * therefore reports its own failure inline and the script always exits 0.
     */
    var NAT_CMD = [
        "printf '@@FWD_SYSCTL@@\\n'; cat /proc/sys/net/ipv4/ip_forward 2>/dev/null",
        "printf '@@FORWARD@@\\n'; iptables -S FORWARD 2>&1 || printf '@@ERROR@@\\n'",
        "printf '@@POSTROUTING@@\\n'; iptables -t nat -S POSTROUTING 2>&1 || printf '@@ERROR@@\\n'"
    ].join("\n");

    /* The container name is read from .env at probe time; empty = not configured. */
    var EASY_PRE = CFG_SH + "c=$(cfg WG_EASY_CONTAINER); [ -n \"$c\" ] || exit 0; ";

    var CMD = {
        privilege: "id -u",
        cfg:       CFG_SH + CFG_KEYS.map(function (k) { return "printf '" + k + "=%s\\n' \"$(cfg " + k + ")\""; }).join("; "),
        hostDump:  "o=$(wg show all dump" + DUMP_TAIL,
        hostList:  "wg show interfaces",
        hostAddr:  "ip -j addr show",
        easyDump:  EASY_PRE + "o=$(podman exec \"$c\" wg show all dump" + DUMP_TAIL,
        easyAddr:  EASY_PRE + "podman exec \"$c\" ip -j addr show",
        easyPs:    EASY_PRE + "podman ps --all --no-trunc --filter \"name=^$c\\$\" " +
                   "--format '{{.Names}}\\t{{.Image}}\\t{{.State}}\\t{{.Status}}\\t{{.RunningFor}}'",
        units:     CFG_SH + "i=$(cfg WG_INTERFACE); i=${i:-wg0}; " +
                   "x=$(cfg WG_EXTRA_UNITS | tr -cd 'A-Za-z0-9@._,-' | tr ',' ' '); " +
                   "systemctl show --property=Id --property=Description --property=LoadState " +
                   "--property=ActiveState --property=SubState --property=UnitFileState " +
                   "\"wg-quick@$i.service\" NetworkManager.service $x",
        nm:        "nmcli -t -f NAME,UUID,TYPE,DEVICE,STATE connection show",
        nat:       NAT_CMD
    };

    /* ------------------------------------------------------------------ *
     * DOM helpers
     * ------------------------------------------------------------------ */

    function $(id) { return document.getElementById(id); }

    function el(tag, opts) {
        var node = document.createElement(tag);
        opts = opts || {};
        if (opts.cls) node.className = opts.cls;
        if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
        if (opts.title) node.setAttribute("title", opts.title);
        if (opts.attrs)
            Object.keys(opts.attrs).forEach(function (k) { node.setAttribute(k, opts.attrs[k]); });
        for (var i = 2; i < arguments.length; i++) {
            var c = arguments[i];
            if (c === null || c === undefined || c === false) continue;
            node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
        }
        return node;
    }

    function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

    /* ------------------------------------------------------------------ *
     * Formatting
     * ------------------------------------------------------------------ */

    function fmtBytes(n) {
        n = Number(n);
        if (!isFinite(n) || n < 0) return "—";
        if (n === 0) return "0 B";
        var units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
        var i = 0;
        while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
        var digits = (i === 0) ? 0 : (n < 10 ? 2 : (n < 100 ? 1 : 0));
        return n.toFixed(digits) + " " + units[i];
    }

    function fmtDuration(secs) {
        secs = Math.max(0, Math.floor(secs));
        if (secs < 60) return secs + "s";
        var m = Math.floor(secs / 60), s = secs % 60;
        if (m < 60) return m + "m " + s + "s";
        var h = Math.floor(m / 60); m %= 60;
        if (h < 24) return h + "h " + m + "m";
        var d = Math.floor(h / 24); h %= 24;
        return d + "d " + h + "h";
    }

    /*
     * The single most useful signal in a WireGuard UI: has this peer completed
     * a handshake recently? Never -> bad, older than STALE_SECS -> warn.
     */
    function handshakeHealth(epoch) {
        epoch = Number(epoch) || 0;
        if (epoch <= 0)
            return { kind: "never", cls: "bad", label: "never", pill: "never" };
        var age = Math.max(0, Math.floor(Date.now() / 1000) - epoch);
        if (age > STALE_SECS)
            return { kind: "stale", cls: "warn", label: fmtDuration(age) + " ago",
                     pill: "stale", age: age };
        return { kind: "ok", cls: "ok", label: fmtDuration(age) + " ago",
                 pill: "connected", age: age };
    }

    function truncKey(k) {
        if (!k || k.length <= 20) return k || "—";
        return k.slice(0, 9) + "…" + k.slice(-7);
    }

    /* Expansion survives re-renders so a poll does not collapse what you opened. */
    var expandedKeys = Object.create(null);

    function keyNode(key) {
        if (!key || key === "(none)")
            return el("span", { cls: "mono", text: "—" });

        var btn = el("button", {
            cls: "keybtn",
            attrs: { type: "button", "aria-label": "public key " + key }
        });

        function paint() {
            var open = !!expandedKeys[key];
            btn.textContent = open ? key : truncKey(key);
            btn.setAttribute("title", key + (open ? "  (click to shorten)"
                                                  : "  (click to show in full)"));
        }
        paint();
        btn.addEventListener("click", function () {
            expandedKeys[key] = !expandedKeys[key];
            paint();
        });
        return btn;
    }

    function pill(text, cls) {
        return el("span", { cls: "pill" + (cls ? " " + cls : ""), text: text });
    }

    /* ------------------------------------------------------------------ *
     * Command execution - all read-only, all non-blocking
     * ------------------------------------------------------------------ */

    var PERM_RE = /not permitted|permission denied|must be root|access denied|not authoriz/i;

    function isPermissionError(msg) { return PERM_RE.test(String(msg || "")); }

    var DENY_PROBLEMS = { "access-denied": 1, "authentication-failed": 1,
                          "not-authorized": 1, "cancelled": 1 };
    var CHANNEL_PROBLEMS = { "internal-error": 1, "protocol-error": 1,
                             "terminated": 1, "disconnected": 1 };

    /*
     * COCKPIT 360 BRIDGE FD LEAK - read before touching any cockpit.spawn.
     *
     * Measured against an unprivileged cockpit-bridge 360-1 (50 spawns each,
     * `ls /proc/<bridge>/fd | wc -l` before/after):
     *     err:"message" (also the DEFAULT when err is omitted)   +2 fds / spawn
     *     err:"out"                                              +1 fd  / spawn
     *     err:"ignore"                                           +1 fd  / spawn
     *     pty:true                                               +0 fds / spawn
     * The bridge never closes the Popen pipe objects of a non-pty stream
     * channel, so the privileged bridge walks to its 1024-fd limit and every
     * later spawn fails with problem "internal-error". The pty path hands the
     * child one pty and closes it, so it is the only option that does not leak.
     * Every cockpit.spawn in this plugin therefore uses { pty: true,
     * err: "out" } (tests/unit/no-leaky-spawn-test.js enforces it).
     *
     * A pty merges stderr into stdout, rewrites \n to \r\n and reports no
     * stderr in the close message, so commands run inside shellWrap(): stderr
     * is folded into stdout explicitly and the exit status is emitted as a
     * trailing marker line. The spawn itself therefore always "succeeds" at
     * the Cockpit level when the shell ran, and failures are classified from
     * the marker, preserving the old err.message / exit-status semantics.
     */
    var RC_MARK = "@@RC@@";

    function shellWrap(script) {
        return "( " + script + "\n) 2>&1; printf '\\n" + RC_MARK + "%s\\n' \"$?\"";
    }

    /* "out\r\n\n@@RC@@3\n" -> { rc: 3, out: "out" }; rc === null if the marker is absent. */
    function parseRc(text) {
        var t = String(text === undefined || text === null ? "" : text).replace(/\r\n/g, "\n");
        var i = t.lastIndexOf("\n" + RC_MARK);
        if (i < 0) return { rc: null, out: t };
        var rc = parseInt(t.slice(i + 1 + RC_MARK.length), 10);
        return { rc: isNaN(rc) ? null : rc, out: t.slice(0, i) };
    }

    /* Run argv with stderr folded in; resolves {rc, out}, rejects only on Cockpit failure. */
    function spawnArgv(argv, superuser) {
        return cockpit.spawn(["/bin/sh", "-c",
                              "\"$@\" 2>&1; printf '\\n" + RC_MARK + "%s\\n' \"$?\"", "sh"].concat(argv),
                             { superuser: superuser, pty: true, err: "out" })
            .then(parseRc);
    }

    function coFail(err) {
        var problem = (err && err.problem) ? String(err.problem) : "";
        var msg = (err && (err.message || err.problem)) || String(err);
        return { ok: false, error: String(msg).trim(),
                 denied: !!DENY_PROBLEMS[problem] || isPermissionError(msg) };
    }

    /*
     * Run several independent sections in ONE spawn. Each section's result is
     * { ok, data } or { ok:false, error, denied } - independent, so one failing
     * section (say podman missing) never masks the others. Resolves to a map
     * name -> result; never rejects.
     */
    function secMark(name) { return "@@S:" + name + "@@"; }

    function buildSections(sections) {
        return sections.map(function (s) {
            return "printf '" + secMark(s[0]) + "\\n'; ( " + s[1] + "\n) 2>&1; " +
                   "printf '\\n@@E:" + s[0] + ":%s@@\\n' \"$?\"";
        }).join("\n");
    }

    function parseSections(text, sections) {
        var t = String(text === undefined || text === null ? "" : text).replace(/\r\n/g, "\n");
        var res = Object.create(null);
        sections.forEach(function (s) {
            var name = s[0], start = t.indexOf(secMark(name) + "\n");
            var endRe = new RegExp("\\n@@E:" + name + ":([0-9]+)@@(\\n|$)");
            if (start < 0) { res[name] = { ok: false, error: "no output from probe", denied: false }; return; }
            var rest = t.slice(start + secMark(name).length + 1);
            var m = endRe.exec(rest);
            if (!m) { res[name] = { ok: false, error: "probe did not finish", denied: false }; return; }
            var body = rest.slice(0, m.index);
            if (m[1] === "0") res[name] = { ok: true, data: body };
            else {
                var msg = body.trim() || ("exit status " + m[1]);
                res[name] = { ok: false, error: msg, denied: isPermissionError(msg) };
            }
        });
        return res;
    }

    function probeSections(sections) {
        var script = buildSections(sections);

        function failAll(f) {
            var res = Object.create(null);
            sections.forEach(function (s) { res[s[0]] = f; });
            return res;
        }
        function anyDenied(res) {
            return sections.some(function (s) { return !res[s[0]].ok && res[s[0]].denied; });
        }
        function run(su) {
            return cockpit.spawn(["/bin/sh", "-c", script],
                                 { superuser: su, pty: true, err: "out" })
                .then(function (out) { return parseSections(out, sections); });
        }

        return run("try").then(function (res) {
            /* Unprivileged "try" can silently downgrade: on a permission failure
               ask once more with "require" so the user gets a real prompt. */
            if (!anyDenied(res)) return res;
            return run("require").then(function (res2) { return res2; },
                                       function () { return res; });
        }, function (err) {
            var problem = (err && err.problem) ? String(err.problem) : "";
            if (!DENY_PROBLEMS[problem] && !CHANNEL_PROBLEMS[problem] &&
                !isPermissionError(err && err.message))
                return failAll(coFail(err));
            return run("require").then(function (r) { return r; },
                                       function (e2) { return failAll(coFail(e2)); });
        });
    }

    /* ------------------------------------------------------------------ *
     * Actions - schema-driven, confirmed, runtime-only
     *
     * The monitoring above stays read-only. The ONLY mutations this page
     * performs are explicit `wg set` commands on host interfaces, each one
     * shown verbatim in a dialog before it runs. They change the kernel's
     * runtime state and nothing else: no NetworkManager profiles, no
     * config files, no systemd units, no firewall rules. Every successful
     * submit ends in poll(true), so the page repaints from re-read data.
     * ------------------------------------------------------------------ */

    /* Resolves with the command's output; rejects { message } on a non-zero exit. */
    function runAction(argv) {
        if (argv[0] === WG_ADMIN) return adminRun(argv.slice(1));
        return spawnArgv(argv, "try").then(function (r) {
            if (r.rc !== 0)
                throw { message: r.out.trim() || ("exit status " + r.rc) };
            return r.out;
        });
    }

    var RE_B64KEY  = "^[A-Za-z0-9+/]{43}=$";
    var RE_CIDR    = "^[0-9a-fA-F.:]+/[0-9]{1,3}$";
    var RE_ENDPOINT = "^\\[?[A-Za-z0-9.:_-]+\\]?:[0-9]{1,5}$";

    function persistNote() {
        return "Runtime change (wg set): it takes effect immediately but lives in the " +
            "kernel only. Make the same change in whatever brings the interface up" +
            (NM_CONNECTION ? " (NetworkManager connection " + NM_CONNECTION + ")" : "") +
            " — wg-quick, NetworkManager or netplan — for it to survive a reconnect or reboot.";
    }

    function peerAddSchema(ifaceName) {
        return {
            title: "Add peer to " + ifaceName,
            intro: persistNote(),
            fields: [
                { id: "pubkey", label: "Public key", type: "text", required: true, span2: true,
                  placeholder: "base64, 44 characters ending in =",
                  pattern: RE_B64KEY, patternHint: "a 44-character base64 WireGuard public key",
                  help: "From `wg pubkey` on the peer. Never paste a private key here." },
                { id: "allowed", label: "Allowed IPs", type: "list", required: true, span2: true,
                  placeholder: "10.20.0.12/32",
                  itemPattern: RE_CIDR, itemHint: "a CIDR like 10.20.0.12/32",
                  help: "One CIDR per line. Both routing and firewall for this peer — keep it tight; /32 for a single client." },
                { id: "endpoint", label: "Endpoint", type: "text",
                  placeholder: "host:51820", pattern: RE_ENDPOINT,
                  patternHint: "host:port",
                  help: "Optional; only for peers with a stable address." },
                { id: "keepalive", label: "Persistent keepalive (s)", type: "int",
                  min: 0, max: 3600, placeholder: "25",
                  help: "Optional; 25 is the usual value for peers behind NAT." }
            ],
            submitLabel: "Add peer",
            build: function (v) {
                var a = ["wg", "set", ifaceName, "peer", v.pubkey,
                         "allowed-ips", v.allowed.join(",")];
                if (v.endpoint) a.push("endpoint", v.endpoint);
                if (v.keepalive !== "" && v.keepalive !== null && v.keepalive !== undefined)
                    a.push("persistent-keepalive", String(v.keepalive));
                return [a];
            }
        };
    }

    function listenPortSchema(iface) {
        return {
            title: "Set listen port on " + iface.name,
            intro: persistNote(),
            fields: [
                { id: "port", label: "Listen port (UDP)", type: "int", required: true,
                  min: 1, max: 65535, value: iface.listenPort || "",
                  help: "Peers connect to this port; remember to forward it on the edge router." }
            ],
            submitLabel: "Set port",
            build: function (v) {
                return [["wg", "set", iface.name, "listen-port", String(v.port)]];
            }
        };
    }

    var WG_ADMIN   = "/usr/local/sbin/wg-admin";
    var TRASH_DAYS = 30;
    var BULK_CHUNK = 100;           /* peers / clients per command */

    var TRASH_NOTE = "Moved to Recently deleted for " + TRASH_DAYS + " days: you can restore it " +
        "from the Recently deleted panel until then.";

    /* Removal goes through wg-admin so the peer is snapshotted into the trash
       first; wg-admin then runs the same runtime-only `wg set ... remove`. */
    function peerRemoveSchema(ifaceName, publicKey) {
        return {
            title: "Remove peer from " + ifaceName,
            intro: "The peer's tunnel stops working immediately. " + TRASH_NOTE + " " + persistNote(),
            fields: [],
            danger: true,
            submitLabel: "Remove peer",
            build: function () {
                return [[WG_ADMIN, "peer-remove", ifaceName, publicKey]];
            }
        };
    }

    /* ------------------------------------------------------------------ *
     * Bulk select + filter - pure helpers (exported for the gjs tests)
     * ------------------------------------------------------------------ */

    var STATUS_FILTERS = [
        { id: "all",   label: "All" },
        { id: "ok",    label: "Connected" },
        { id: "stale", label: "Stale" },
        { id: "never", label: "Never connected" }
    ];

    function peerKind(p) { return handshakeHealth(p.handshake).kind; }

    function filterCounts(peers) {
        var c = { all: peers.length, ok: 0, stale: 0, never: 0 };
        peers.forEach(function (p) { c[peerKind(p)]++; });
        return c;
    }

    /* flt = { status: all|ok|stale|never, text } ; text matches key, endpoint or allowed IP. */
    function filterPeers(peers, flt) {
        var st = (flt && flt.status) || "all";
        var q = String((flt && flt.text) || "").trim().toLowerCase();
        return peers.filter(function (p) {
            if (st !== "all" && peerKind(p) !== st) return false;
            if (!q) return true;
            return String(p.publicKey || "").toLowerCase().indexOf(q) >= 0 ||
                   String(p.endpoint || "").toLowerCase().indexOf(q) >= 0 ||
                   p.allowedIps.some(function (ip) { return ip.toLowerCase().indexOf(q) >= 0; });
        });
    }

    /* sel: key -> true. Returns the selected keys that are present in `peers`. */
    function pruneSelection(sel, peers) {
        var present = Object.create(null);
        peers.forEach(function (p) { present[p.publicKey] = true; });
        Object.keys(sel).forEach(function (k) { if (!present[k]) delete sel[k]; });
        return sel;
    }

    /* "Select all shown": touches ONLY the given (visible) peers. */
    function setAllShown(sel, shown, checked) {
        shown.forEach(function (p) {
            if (checked) sel[p.publicKey] = true; else delete sel[p.publicKey];
        });
        return sel;
    }

    function selectedKeys(sel) {
        return Object.keys(sel).filter(function (k) { return sel[k]; }).sort();
    }

    function chunk(list, n) {
        var out = [];
        for (var i = 0; i < list.length; i += n) out.push(list.slice(i, i + n));
        return out;
    }

    /* A wg-admin client owns a peer when its tunnel IP is that peer's /32. */
    function matchClients(peers, clients) {
        var byIp = Object.create(null);
        (clients || []).forEach(function (c) { if (c.ip) byIp[c.ip + "/32"] = c; });
        var matched = [], unmatched = [], seen = Object.create(null);
        peers.forEach(function (p) {
            var hit = null;
            for (var i = 0; i < p.allowedIps.length && !hit; i++)
                if (byIp[p.allowedIps[i]]) hit = byIp[p.allowedIps[i]];
            if (hit && !seen[hit.name]) { seen[hit.name] = true; matched.push({ key: p.publicKey, client: hit.name }); }
            else if (hit) matched.push({ key: p.publicKey, client: hit.name });
            else unmatched.push(p.publicKey);
        });
        return { matched: matched, unmatched: unmatched };
    }

    /*
     * The exact commands for a bulk removal. With alsoClients, peers owned by a
     * wg-admin client are deleted persistently with `del-client` (one call per
     * BULK_CHUNK names); the rest use the runtime `peer-remove`.
     */
    function buildBulkCommands(iface, peers, clients, alsoClients) {
        var m = matchClients(peers, alsoClients ? clients : []);
        var names = [];
        m.matched.forEach(function (x) { if (names.indexOf(x.client) < 0) names.push(x.client); });
        var cmds = [];
        chunk(names, BULK_CHUNK).forEach(function (c) {
            cmds.push([WG_ADMIN, "del-client"].concat(c));
        });
        chunk(m.unmatched, BULK_CHUNK).forEach(function (c) {
            cmds.push([WG_ADMIN, "peer-remove", iface].concat(c));
        });
        return cmds;
    }

    function keySummary(keys) {
        var first = keys.slice(0, 10).map(truncKey).join("\n");
        return keys.length > 10 ? first + "\nand " + (keys.length - 10) + " more" : first;
    }

    function bulkRemoveSchema(iface, peers, clients) {
        var m = matchClients(peers, clients);
        var keys = peers.map(function (p) { return p.publicKey; });
        var fields = [];
        if (m.matched.length)
            fields.push({ id: "alsoClients", label: "Also delete matching wg-admin clients (persistent)",
                          type: "bool", value: true,
                          help: m.matched.length + " of " + keys.length + " selected peers belong to a " +
                                "wg-admin client (tunnel IP = the peer's /32). Those are deleted through " +
                                "wg-admin, which also removes their netplan entry so they stay gone; " +
                                "the rest are removed at runtime only." });
        var extra = [
            el("div", { cls: "wg-subtle", text: keys.length + " peer" + (keys.length === 1 ? "" : "s") +
                                               " on " + iface + ":" }),
            el("pre", { cls: "wg-rules", text: keySummary(keys) })
        ];
        return {
            title: "Remove " + keys.length + " peer" + (keys.length === 1 ? "" : "s") + " from " + iface,
            intro: "These peers' tunnels stop working immediately. " + TRASH_NOTE + " " + persistNote(),
            extra: extra,
            fields: fields,
            danger: true,
            submitLabel: "Remove " + keys.length + " peer" + (keys.length === 1 ? "" : "s"),
            build: function (v) {
                return buildBulkCommands(iface, peers, clients, !!v.alsoClients);
            }
        };
    }

    /* Run a wg-admin verb through the Clients module's shared mutation queue
       (so the Clients list refreshes too); falls back to a direct call. */
    function adminRun(args) {
        if (window.WGClient && typeof WGClient.mutate === "function")
            return WGClient.mutate(args).then(function (res) {
                if (!res.ok)
                    throw { message: (res.fault.title || "failed") +
                                     (res.fault.detail ? ": " + res.fault.detail : "") };
                return reportResults(res.data);
            });
        return spawnArgv([WG_ADMIN].concat(args), "require").then(function (r) {
            if (r.rc !== 0) throw { message: r.out.trim() || ("exit status " + r.rc) };
            var data; try { data = JSON.parse(r.out.trim()); } catch (e) { data = null; }
            return reportResults(data);
        });
    }

    /* A verb that ran can still have refused individual items. */
    function reportResults(data) {
        var bad = ((data && data.results) || []).filter(function (x) { return x.ok === false; });
        if (bad.length)
            throw { message: bad.length + " item(s) failed, the rest were applied:\n" +
                    bad.slice(0, 10).map(function (x) {
                        return (x.name || x.key || x.id) + ": " + (x.error || "failed");
                    }).join("\n") };
        return data;
    }

    /*
     * The generic form dialog: renders a schema's fields, validates them,
     * previews the exact argv, runs it. Adding an action is adding a schema
     * above — no new UI code.
     */
    function schemaForm(schema) {
        var root = $("wg-modal-root");
        clear(root);

        var getters = {};
        var errNodes = {};
        var previewPre = el("pre", { cls: "wg-rules" });
        var errBox = el("div");
        var busyNote = el("div", { cls: "wg-hint" });
        var submitBtn;

        function close() {
            clear(root);
            document.removeEventListener("keydown", onKey);
        }

        function onKey(ev) {
            if (ev.key === "Escape") close();
        }

        function collect() {
            var v = {};
            Object.keys(getters).forEach(function (id) { v[id] = getters[id](); });
            return v;
        }

        function setErr(f, msg) {
            clear(errNodes[f.id]);
            if (msg)
                errNodes[f.id].appendChild(el("div", { cls: "wg-ferr", text: msg }));
        }

        function validate(values) {
            var ok = true;
            schema.fields.forEach(function (f) {
                var val = values[f.id];
                var msg = null;
                if (f.type === "list") {
                    if (f.required && !val.length)
                        msg = "At least one entry is required.";
                    else if (f.itemPattern) {
                        var re = new RegExp(f.itemPattern);
                        for (var i = 0; i < val.length; i++) {
                            if (!re.test(val[i])) {
                                msg = "“" + val[i] + "” is not " + (f.itemHint || "valid") + ".";
                                break;
                            }
                        }
                    }
                } else if (f.type === "int") {
                    var s = String(val === null || val === undefined ? "" : val).trim();
                    if (f.required && s === "")
                        msg = "Required.";
                    else if (s !== "") {
                        var n = Number(s);
                        if (!isFinite(n) || Math.floor(n) !== n)
                            msg = "Must be a whole number.";
                        else if ((f.min !== undefined && n < f.min) ||
                                 (f.max !== undefined && n > f.max))
                            msg = "Must be between " + f.min + " and " + f.max + ".";
                    }
                } else {
                    var t = String(val || "").trim();
                    if (f.required && !t)
                        msg = "Required.";
                    else if (t && f.pattern && !new RegExp(f.pattern).test(t))
                        msg = "Must be " + (f.patternHint || "valid") + ".";
                }
                setErr(f, msg);
                if (msg) ok = false;
            });
            return ok;
        }

        function commands(values) {
            try { return schema.build(values) || []; } catch (e) { return []; }
        }

        function updatePreview() {
            var cmds = commands(collect());
            previewPre.textContent = cmds.length
                ? cmds.map(function (a) { return a.join(" "); }).join("\n")
                : "(no command yet)";
        }

        function fieldNode(f) {
            var wrap = el("div", { cls: "wg-field" + (f.span2 ? " wg-span2" : "") });
            errNodes[f.id] = el("div");

            var label = el("label", {}, f.label,
                f.required ? el("span", { cls: "wg-req", text: "*" }) : "");
            if (f.type === "bool") label = null;

            var control;
            if (f.type === "bool") {
                control = el("input", { attrs: { type: "checkbox" } });
                control.checked = !!f.value;
                getters[f.id] = function () { return !!control.checked; };
                control.addEventListener("change", updatePreview);
                var cb = el("label", { cls: "wg-check" }, control, f.label);
                wrap.appendChild(cb);
                if (f.help) wrap.appendChild(el("div", { cls: "wg-fhelp", text: f.help }));
                return wrap;
            }
            if (f.type === "list") {
                control = el("textarea", { cls: "wg-textarea",
                    attrs: { rows: "3", placeholder: f.placeholder || "" } });
                if (f.value) control.value = f.value;
                getters[f.id] = function () {
                    return control.value.split("\n")
                        .map(function (s) { return s.trim(); })
                        .filter(Boolean);
                };
            } else {
                control = el("input", { cls: "wg-input",
                    attrs: { type: "text", placeholder: f.placeholder || "" } });
                if (f.value !== undefined && f.value !== null && f.value !== "")
                    control.value = String(f.value);
                getters[f.id] = function () { return control.value.trim(); };
            }
            control.addEventListener("input", updatePreview);

            if (label) wrap.appendChild(label);
            wrap.appendChild(control);
            if (f.help) wrap.appendChild(el("div", { cls: "wg-fhelp", text: f.help }));
            wrap.appendChild(errNodes[f.id]);
            return wrap;
        }

        function onSubmit() {
            var values = collect();
            clear(errBox);
            if (!validate(values)) return;
            var cmds = commands(values);
            if (!cmds.length) return;

            submitBtn.disabled = true;
            clear(busyNote);
            busyNote.appendChild(el("span", { cls: "wg-spin" }));
            busyNote.appendChild(document.createTextNode(" Running…"));

            var chain = Promise.resolve();
            cmds.forEach(function (argv) {
                chain = chain.then(function () { return runAction(argv); });
            });
            chain.then(function () {
                close();
                poll(true);
            }).catch(function (err) {
                var msg = (err && (err.message || err.problem)) || String(err);
                submitBtn.disabled = false;
                clear(busyNote);
                poll(true);                 /* a partial batch may have changed things */
                var box = el("div", { cls: "wg-alert bad" });
                box.appendChild(el("h3", { text: isPermissionError(msg)
                    ? "Administrative access required"
                    : "The command failed" }));
                box.appendChild(el("div", { cls: "wg-subtle", text: isPermissionError(msg)
                    ? "wg set needs root and it was not granted, so nothing was changed."
                    : "wg reported:" }));
                box.appendChild(el("pre", { cls: "wg-rules", text: String(msg).trim() }));
                errBox.appendChild(box);
            });
        }

        submitBtn = el("button", { cls: "wg-btn primary" + (schema.danger ? " danger" : ""),
                                   attrs: { type: "button" }, text: schema.submitLabel });
        submitBtn.addEventListener("click", onSubmit);

        var cancelBtn = el("button", { cls: "wg-btn", attrs: { type: "button" }, text: "Cancel" });
        cancelBtn.addEventListener("click", close);

        var body = el("div", { cls: "wg-modal-body" });
        if (schema.intro) body.appendChild(el("p", { cls: "wg-hint", text: schema.intro }));
        (schema.extra || []).forEach(function (n) { body.appendChild(n); });
        if (schema.fields.length) {
            var grid = el("div", { cls: "wg-form-grid" });
            schema.fields.forEach(function (f) { grid.appendChild(fieldNode(f)); });
            body.appendChild(grid);
        }
        body.appendChild(el("div", { cls: "wg-subtle", text: "Command to be run:" }));
        body.appendChild(previewPre);
        body.appendChild(errBox);
        body.appendChild(busyNote);

        var dialog = el("div", { cls: "wg-modal",
                                 attrs: { role: "dialog", "aria-modal": "true" } },
            el("div", { cls: "wg-modal-head", text: schema.title }),
            body,
            el("div", { cls: "wg-modal-foot" }, cancelBtn, submitBtn));

        var backdrop = el("div", { cls: "wg-modal-backdrop" }, dialog);
        backdrop.addEventListener("click", function (ev) {
            if (ev.target === backdrop) close();
        });

        root.appendChild(backdrop);
        document.addEventListener("keydown", onKey);
        updatePreview();
        var first = dialog.querySelector("input, textarea");
        (first || submitBtn).focus();
    }

    /* ------------------------------------------------------------------ *
     * Parsers
     * ------------------------------------------------------------------ */

    /*
     * `wg show all dump`:
     *   interface line, 5 fields: iface privkey pubkey listen-port fwmark
     *   peer line,      9 fields: iface pubkey psk endpoint allowed-ips
     *                             handshake rx tx keepalive
     * Fields 1 (private key) and, on peer lines, 2 (pre-shared key) are
     * already redacted host-side and are never read below.
     */
    function parseWgDump(text) {
        var ifaces = [], byName = Object.create(null);

        String(text || "").split("\n").forEach(function (line) {
            if (!line) return;
            var f = line.split("\t");

            if (f.length === 5) {
                var iface = byName[f[0]];
                if (!iface) {
                    iface = { name: f[0], peers: [] };
                    byName[f[0]] = iface;
                    ifaces.push(iface);
                }
                /* f[1] is the PRIVATE KEY - deliberately never touched. */
                iface.publicKey  = f[2];
                iface.listenPort = f[3];
                iface.fwmark     = f[4];

            } else if (f.length === 9) {
                var target = byName[f[0]];
                if (!target) {
                    target = { name: f[0], publicKey: null, listenPort: null, peers: [] };
                    byName[f[0]] = target;
                    ifaces.push(target);
                }
                target.peers.push({
                    publicKey:    f[1],
                    /* f[2] is the PRE-SHARED KEY - only its presence is used. */
                    presharedKey: (f[2] === "(none)") ? null : "set",
                    endpoint:     (f[3] === "(none)") ? null : f[3],
                    allowedIps:   (!f[4] || f[4] === "(none)") ? [] : f[4].split(","),
                    handshake:    Number(f[5]) || 0,
                    rx:           Number(f[6]) || 0,
                    tx:           Number(f[7]) || 0,
                    keepalive:    (f[8] === "off") ? null : f[8]
                });
            }
        });
        return ifaces;
    }

    /* `ip -j addr show` -> { ifname: { mtu, operstate, flags, addrs[] } } */
    function parseIpJson(text) {
        var map = Object.create(null), arr;
        try { arr = JSON.parse(text); } catch (e) { return map; }
        if (!Array.isArray(arr)) return map;

        arr.forEach(function (link) {
            if (!link || !link.ifname) return;
            map[link.ifname] = {
                mtu: link.mtu,
                operstate: link.operstate,
                flags: link.flags || [],
                addrs: (link.addr_info || [])
                    .filter(function (a) { return a.scope !== "link" && a.scope !== "host"; })
                    .map(function (a) { return a.local + "/" + a.prefixlen; })
            };
        });
        return map;
    }

    /* `systemctl show` over several units emits blank-line-separated blocks. */
    function parseUnits(text) {
        var out = [];
        String(text || "").split(/\n\s*\n/).forEach(function (block) {
            if (!block.trim()) return;
            var obj = {};
            block.split("\n").forEach(function (line) {
                var i = line.indexOf("=");
                if (i > 0) obj[line.slice(0, i)] = line.slice(i + 1);
            });
            if (obj.Id) out.push(obj);
        });
        return out;
    }

    function parseNmcli(text) {
        return String(text || "").split("\n").filter(Boolean).map(function (line) {
            var f = line.split(":");
            return { name: f[0], uuid: f[1], type: f[2], device: f[3], state: f[4] };
        });
    }

    function parseNat(text) {
        var buckets = { sysctl: [], forward: [], postrouting: [] };
        var section = null;

        String(text || "").split("\n").forEach(function (line) {
            if (line === "@@FWD_SYSCTL@@")   { section = "sysctl";      return; }
            if (line === "@@FORWARD@@")      { section = "forward";     return; }
            if (line === "@@POSTROUTING@@")  { section = "postrouting"; return; }
            if (section && line.trim()) buckets[section].push(line);
        });

        function section_of(lines) {
            if (lines.indexOf("@@ERROR@@") >= 0) {
                return { rules: [], error: lines.filter(function (l) {
                    return l !== "@@ERROR@@";
                }).join(" ").trim() || "command failed" };
            }
            return { rules: lines, error: null };
        }

        return {
            ipForward: buckets.sysctl.length ? buckets.sysctl[0].trim() : null,
            forward: section_of(buckets.forward),
            postrouting: section_of(buckets.postrouting)
        };
    }

    function parsePs(text) {
        var line = String(text || "").split("\n").filter(Boolean)[0];
        if (!line) return null;
        var f = line.split("\t");
        return { name: f[0], image: f[1], state: f[2], status: f[3], runningFor: f[4] };
    }

    /* The deployed .env, as read by the "cfg" probe section. */
    var siteCfg = { loaded: false, WG_INTERFACE: "" };

    function applyCfg(sec) {
        var c = { loaded: true };
        CFG_KEYS.forEach(function (k) { c[k] = ""; });
        if (sec && sec.ok) {
            String(sec.data || "").replace(/\r/g, "").split("\n").forEach(function (line) {
                var i = line.indexOf("=");
                if (i > 0 && CFG_KEYS.indexOf(line.slice(0, i)) >= 0)
                    c[line.slice(0, i)] = line.slice(i + 1).trim();
            });
        }
        siteCfg = c;
        EASY_CONTAINER = c.WG_EASY_CONTAINER;
        /* Only ever link to a real http(s) URL; anything else is ignored. */
        EASY_UI = /^https?:\/\/[^\s"'<>]+$/.test(c.WG_EASY_UI) ? c.WG_EASY_UI : "";
        NM_CONNECTION = c.WG_NM_CONNECTION;
    }

    function routedItems() {
        return String(siteCfg.WG_ROUTED_SUBNETS || "").split(",")
            .map(function (x) { return x.trim(); }).filter(Boolean);
    }

    /* Rules naming the tunnel interface or one of the configured routed subnets. */
    function isWgRule(rule) {
        var wgif = siteCfg.WG_INTERFACE || "wg0";
        var tokens = [wgif].concat(routedItems());
        var words = String(rule).split(/\s+/);
        return tokens.some(function (t) {
            return words.indexOf(t) >= 0 || (t.indexOf("/") < 0 ? false : rule.indexOf(t) >= 0);
        });
    }

    /* ------------------------------------------------------------------ *
     * State
     * ------------------------------------------------------------------ */

    var state = {
        privileged: null,                                    /* null = unknown yet */
        host: { ifaces: [], addrs: {}, list: [], err: null, denied: false },
        easy: { ifaces: [], addrs: {}, ps: null, err: null, denied: false, psErr: null },
        units: [], unitsErr: null,
        nm: [], nmErr: null,
        nat: null, natErr: null,
        lastUpdate: null,
        loading: false
    };

    var tick = 0;
    var timer = null;
    var inFlight = false;
    var pollPending = false;     /* a forced poll arrived mid-flight: run one more after */
    var pollGen = 0;             /* generation of the newest poll started */

    /* Live-ageing handshake cells, refreshed in place between polls. */
    var ageWidgets = [];

    /* ------------------------------------------------------------------ *
     * Collection
     * ------------------------------------------------------------------ */

    var FAST_SECTIONS = [
        ["privilege", CMD.privilege],
        ["cfg",       CMD.cfg],
        ["hostDump",  CMD.hostDump],
        ["hostList",  CMD.hostList],
        ["hostAddr",  CMD.hostAddr],
        ["easyDump",  CMD.easyDump],
        ["easyPs",    CMD.easyPs]
    ];
    var SLOW_SECTIONS = [
        ["units",    CMD.units],
        ["nm",       CMD.nm],
        ["nat",      CMD.nat],
        ["easyAddr", CMD.easyAddr]
    ];

    /* One spawn per tick (was six); sections fail independently. */
    function collectFast(gen) {
        return probeSections(FAST_SECTIONS).then(function (r) {
            if (gen !== pollGen) return;      /* superseded by a newer poll */
            applyCfg(r.cfg);
            var priv = r.privilege, dump = r.hostDump, list = r.hostList, addr = r.hostAddr,
                eDump = r.easyDump, ps = r.easyPs;

            state.privileged = priv.ok ? (priv.data.trim() === "0") : null;

            if (dump.ok) {
                state.host.ifaces = parseWgDump(dump.data);
                state.host.err = null;
                state.host.denied = false;
            } else {
                state.host.ifaces = [];
                state.host.err = dump.error;
                state.host.denied = dump.denied || state.privileged === false;
            }

            state.host.list  = list.ok ? list.data.split(/\s+/).filter(Boolean) : [];
            state.host.addrs = addr.ok ? parseIpJson(addr.data) : {};

            if (eDump.ok) {
                state.easy.ifaces = parseWgDump(eDump.data);
                state.easy.err = null;
                state.easy.denied = false;
            } else {
                state.easy.ifaces = [];
                state.easy.err = eDump.error;
                /*
                 * wg-easy is a ROOTFUL container. Unprivileged, podman talks to
                 * the caller's own rootless store and honestly reports "no such
                 * container" - which is a privilege problem, not a missing
                 * container, so classify it as such.
                 */
                state.easy.denied = eDump.denied || state.privileged === false;
            }

            state.easy.ps    = ps.ok ? parsePs(ps.data) : null;
            state.easy.psErr = ps.ok ? null : ps.error;
        });
    }

    function collectSlow(gen) {
        return probeSections(SLOW_SECTIONS).then(function (r) {
            if (gen !== pollGen) return;      /* superseded by a newer poll */
            var units = r.units, nm = r.nm, nat = r.nat, eAddr = r.easyAddr;

            state.units    = units.ok ? parseUnits(units.data) : [];
            state.unitsErr = units.ok ? null : units.error;

            state.nm    = nm.ok ? parseNmcli(nm.data) : [];
            state.nmErr = nm.ok ? null : nm.error;

            state.nat    = nat.ok ? parseNat(nat.data) : null;
            state.natErr = nat.ok ? null : nat.error;

            state.easy.addrs = eAddr.ok ? parseIpJson(eAddr.data) : {};
        });
    }

    /*
     * Nothing blocks: the previous snapshot stays on screen while commands run.
     * An overlapping AUTO tick is dropped, but a FORCED poll (issued right after
     * a mutation, so the page reflects it) must never be lost: its snapshot has
     * to be taken after the mutation. If one arrives mid-flight, remember it and
     * run exactly one more forced poll when the current one finishes (trailing
     * coalesce). The in-flight poll's snapshot pre-dates the mutation, so it is
     * superseded rather than painted over the removed peer.
     */
    function poll(force) {
        if (inFlight) {
            if (force) pollPending = true;
            return;
        }
        inFlight = true;
        pollPending = false;
        var gen = ++pollGen;
        state.loading = true;
        renderTopbar();

        var jobs = [collectFast(gen)];
        if (force || tick % SLOW_EVERY === 0) jobs.push(collectSlow(gen));
        tick++;

        Promise.all(jobs).catch(function (e) {
            console.error("cockpit-wireguard: poll failed", e);   /* probe() never rejects */
        }).then(function () {
            inFlight = false;
            if (pollPending) {            /* snapshot is stale: skip painting it */
                pollPending = false;
                poll(true);
                return;
            }
            state.loading = false;
            state.lastUpdate = new Date();
            render();
        });
    }

    function schedule() {
        if (timer) { window.clearInterval(timer); timer = null; }
        if ($("wg-auto").checked)
            timer = window.setInterval(function () {
                if (!document.hidden) poll(false);
            }, FAST_MS);
    }

    /* ------------------------------------------------------------------ *
     * Rendering
     * ------------------------------------------------------------------ */

    function renderTopbar() {
        var u = $("wg-updated");
        if (!state.lastUpdate)
            u.textContent = state.loading ? "Loading…" : "";
        else
            u.textContent = "Updated " + state.lastUpdate.toLocaleTimeString() +
                            (state.loading ? " · refreshing…" : "");
    }

    function renderBanner() {
        var box = $("wg-banner");
        clear(box);

        var denied = [];
        if (state.host.denied)
            denied.push("peer list, public keys, handshakes and transfer counters " +
                        "for host tunnels (wg show — the kernel restricts this to root)");
        if (state.easy.denied && EASY_CONTAINER)
            denied.push("the rootful Podman container " + EASY_CONTAINER +
                        " (podman ps / podman exec must run as root to see it)");
        if (state.nat && (state.nat.forward.error || state.nat.postrouting.error))
            denied.push("NAT and forwarding rules (iptables)");

        if (denied.length) {
            var a = el("div", { cls: "wg-alert warn" });
            a.appendChild(el("h3", { text: "Showing unprivileged data only" }));
            a.appendChild(el("div", { cls: "wg-subtle",
                text: "Turn on “Administrative access” in the Cockpit header to read " +
                      "the rest. Everything below that does not need root is still live." }));
            var ul = el("ul");
            denied.forEach(function (d) { ul.appendChild(el("li", { text: "Needs root: " + d })); });
            a.appendChild(ul);
            box.appendChild(a);
        }

        /* Failures that are not about privilege deserve their own, louder box. */
        var faults = [];
        if (state.host.err && !state.host.denied) faults.push("wg show: " + state.host.err);
        if (state.easy.err && !state.easy.denied) faults.push("wg-easy: " + state.easy.err);
        if (state.unitsErr)                       faults.push("systemctl: " + state.unitsErr);
        if (state.nmErr)                          faults.push("nmcli: " + state.nmErr);
        if (state.natErr)                         faults.push("iptables: " + state.natErr);

        if (faults.length) {
            var b = el("div", { cls: "wg-alert bad" });
            b.appendChild(el("h3", { text: "Some data could not be read" }));
            var ul2 = el("ul");
            faults.forEach(function (f) { ul2.appendChild(el("li", { cls: "mono", text: f })); });
            b.appendChild(ul2);
            box.appendChild(b);
        }
    }

    function allPeers() {
        var peers = [];
        state.host.ifaces.forEach(function (i) { peers = peers.concat(i.peers); });
        state.easy.ifaces.forEach(function (i) { peers = peers.concat(i.peers); });
        return peers;
    }

    function renderSummary() {
        var box = $("wg-summary");
        clear(box);

        var peers = allPeers();
        var ok = 0, stale = 0, never = 0, rx = 0, tx = 0;
        peers.forEach(function (p) {
            var k = handshakeHealth(p.handshake).kind;
            if (k === "ok") ok++; else if (k === "stale") stale++; else never++;
            rx += p.rx; tx += p.tx;
        });

        var ifaceCount = state.host.ifaces.length + state.easy.ifaces.length;
        if (!ifaceCount) ifaceCount = state.host.list.length;

        function tile(n, label, cls) {
            return el("div", { cls: "wg-tile" + (cls ? " " + cls : "") },
                      el("div", { cls: "n", text: n }),
                      el("div", { cls: "l", text: label }));
        }

        box.appendChild(tile(ifaceCount, "Interfaces"));
        box.appendChild(tile(peers.length, "Peers"));
        box.appendChild(tile(ok, "Handshake < " + Math.round(STALE_SECS / 60) + "m",
                             ok ? "ok" : ""));
        box.appendChild(tile(stale, "Stale", stale ? "warn" : ""));
        box.appendChild(tile(never, "Never connected", never ? "bad" : ""));
        box.appendChild(tile(fmtBytes(rx), "Received"));
        box.appendChild(tile(fmtBytes(tx), "Sent"));
    }

    function peerTable(peers, ifaceName, managed, bulkCtx) {
        if (!peers.length)
            return el("div", { cls: "wg-empty", text: "No peers configured on this interface." });

        var table = el("table", { cls: "wg-table" });
        var hrow = el("tr");
        var headers = ["Peer public key", "Status", "Last handshake", "Endpoint", "Allowed IPs",
                       "Received", "Sent", "Keepalive", "PSK"];
        if (managed) headers.push("Actions");
        if (bulkCtx) {
            var allBox = el("input", { cls: "wg-rowcheck",
                attrs: { type: "checkbox", "aria-label": "Select all shown peers",
                         "data-wg-focus": "selall:" + ifaceName,
                         title: "Select all peers shown by the current filter" } });
            var nSel = peers.filter(function (p) { return bulkCtx.sel[p.publicKey]; }).length;
            allBox.checked = nSel === peers.length && nSel > 0;
            allBox.indeterminate = nSel > 0 && nSel < peers.length;
            allBox.addEventListener("change", function () {
                setAllShown(bulkCtx.sel, peers, allBox.checked);
                bulkCtx.changed();
            });
            hrow.appendChild(el("th", { cls: "wg-selcol" }, allBox));
        }
        headers.forEach(function (h) {
            hrow.appendChild(el("th", { text: h }));
        });
        table.appendChild(el("thead", {}, hrow));

        var tbody = el("tbody");
        var rank = { never: 0, stale: 1, ok: 2 };      /* worst first */

        peers.slice().sort(function (a, b) {
            var ka = rank[handshakeHealth(a.handshake).kind];
            var kb = rank[handshakeHealth(b.handshake).kind];
            if (ka !== kb) return ka - kb;
            return (b.handshake || 0) - (a.handshake || 0);
        }).forEach(function (p) {
            var h = handshakeHealth(p.handshake);
            var tr = el("tr", { cls: "peer-" + h.kind });

            if (bulkCtx) {
                var rowBox = el("input", { cls: "wg-rowcheck",
                    attrs: { type: "checkbox", "aria-label": "Select peer " + truncKey(p.publicKey) } });
                rowBox.checked = !!bulkCtx.sel[p.publicKey];
                rowBox.addEventListener("change", function () {
                    if (rowBox.checked) bulkCtx.sel[p.publicKey] = true;
                    else delete bulkCtx.sel[p.publicKey];
                    bulkCtx.changed();
                });
                tr.appendChild(el("td", { cls: "wg-selcol" }, rowBox));
            }

            tr.appendChild(el("td", {}, keyNode(p.publicKey)));

            var pillNode = pill(h.pill, h.cls);
            tr.appendChild(el("td", { cls: "nowrap" }, pillNode));

            var ageNode = el("td", { cls: "nowrap mono", text: h.label,
                title: p.handshake ? new Date(p.handshake * 1000).toString()
                                   : "no handshake has ever completed" });
            tr.appendChild(ageNode);
            ageWidgets.push({ epoch: p.handshake, cell: ageNode, pill: pillNode, row: tr });

            tr.appendChild(el("td", { cls: "mono", text: p.endpoint || "—",
                title: p.endpoint ? "" : "this peer has never contacted the host" }));

            var ips = el("td", { cls: "mono" });
            if (!p.allowedIps.length) {
                ips.textContent = "—";
            } else {
                p.allowedIps.forEach(function (ip, i) {
                    if (i) ips.appendChild(el("br"));
                    ips.appendChild(document.createTextNode(ip));
                });
            }
            tr.appendChild(ips);

            tr.appendChild(el("td", { cls: "num mono", text: fmtBytes(p.rx),
                                      title: p.rx + " bytes" }));
            tr.appendChild(el("td", { cls: "num mono", text: fmtBytes(p.tx),
                                      title: p.tx + " bytes" }));
            tr.appendChild(el("td", { cls: "nowrap mono",
                                      text: p.keepalive ? p.keepalive + "s" : "off" }));
            tr.appendChild(el("td", { cls: "nowrap", text: p.presharedKey ? "yes" : "no - not PQ-hardened",
                title: p.presharedKey ? "pre-shared key values are never read or displayed"
                    : "no PresharedKey: this peer's tunnel key exchange is classical only (see README: Post-quantum encryption)" }));

            if (managed) {
                var rm = el("button", { cls: "wg-btn danger sm",
                                        attrs: { type: "button" }, text: "Remove" });
                rm.addEventListener("click", function () {
                    schemaForm(peerRemoveSchema(ifaceName, p.publicKey));
                });
                tr.appendChild(el("td", { cls: "nowrap" }, rm));
            }

            tbody.appendChild(tr);
        });

        table.appendChild(tbody);
        return el("div", { cls: "wg-table-wrap" }, table);
    }

    /* Age the handshake cells between polls without rebuilding the DOM. */
    function refreshAges() {
        var changedKind = false;
        ageWidgets.forEach(function (w) {
            var h = handshakeHealth(w.epoch);
            if (w.cell.textContent !== h.label) w.cell.textContent = h.label;
            if (w.pill.textContent !== h.pill) {
                w.pill.textContent = h.pill;
                w.pill.className = "pill " + h.cls;
                changedKind = true;
            }
            var cls = "peer-" + h.kind;
            if (w.row.className !== cls) { w.row.className = cls; changedKind = true; }
        });
        if (changedKind) renderSummary();      /* a peer just crossed the threshold */
    }

    function linkStatePill(link) {
        if (!link) return pill("unknown");
        var up = (link.flags || []).indexOf("UP") >= 0;
        return pill(up ? "up" : "down", up ? "ok" : "bad");
    }

    /* ------------------------------------------------------------------ *
     * Peer toolbar: actions + filter + bulk select, ABOVE the table
     * ------------------------------------------------------------------ */

    var bulk = { sel: Object.create(null), flt: Object.create(null) };   /* by iface */

    function lsGet(k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } }
    function lsSet(k, v) { try { window.localStorage.setItem(k, v); } catch (e) { /* blocked */ } }

    function fltFor(ifaceName) {
        var f = bulk.flt[ifaceName];
        if (!f) {
            f = { status: "all", text: "" };
            try {
                var saved = JSON.parse(lsGet("wg:peerfilter:" + ifaceName) || "null");
                if (saved && typeof saved === "object") {
                    if (STATUS_FILTERS.some(function (x) { return x.id === saved.status; }))
                        f.status = saved.status;
                    if (typeof saved.text === "string") f.text = saved.text.slice(0, 200);
                }
            } catch (e) { /* ignore corrupt value */ }
            bulk.flt[ifaceName] = f;
        }
        return f;
    }

    function saveFlt(ifaceName) {
        lsSet("wg:peerfilter:" + ifaceName, JSON.stringify(fltFor(ifaceName)));
    }

    function selFor(ifaceName) {
        return bulk.sel[ifaceName] || (bulk.sel[ifaceName] = Object.create(null));
    }

    /* Peers visible under the current filter; the selection is trimmed to
       peers that still exist AND are still shown (a poll can move a peer
       between statuses). Selection survives the 5 s repaint: it lives here,
       keyed by public key, not in the DOM. */
    function shownPeers(iface) {
        var shown = filterPeers(iface.peers, fltFor(iface.name));
        var sel = selFor(iface.name);
        pruneSelection(sel, shown);
        return shown;
    }

    function bulkCtxFor(iface) {
        return { sel: selFor(iface.name), changed: function () { renderHost(); } };
    }

    function peerToolbar(iface) {
        var flt = fltFor(iface.name);
        var counts = filterCounts(iface.peers);
        var sel = selFor(iface.name);
        pruneSelection(sel, filterPeers(iface.peers, flt));
        var nSel = selectedKeys(sel).length;
        var bar = el("div", { cls: "wg-toolbar", attrs: { role: "toolbar",
                                                          "aria-label": "Peer actions for " + iface.name } });

        var addBtn = el("button", { cls: "wg-btn primary sm", attrs: { type: "button" }, text: "Add peer" });
        addBtn.addEventListener("click", function () { schemaForm(peerAddSchema(iface.name)); });
        var portBtn = el("button", { cls: "wg-btn sm", attrs: { type: "button" }, text: "Set port" });
        portBtn.addEventListener("click", function () { schemaForm(listenPortSchema(iface)); });
        bar.appendChild(el("span", { cls: "wg-actions" }, addBtn, portBtn));

        if (!iface.peers.length) return bar;

        var chips = el("span", { cls: "wg-chips", attrs: { role: "group", "aria-label": "Filter by status" } });
        STATUS_FILTERS.forEach(function (f) {
            var on = flt.status === f.id;
            var c = el("button", { cls: "wg-chip" + (on ? " on" : ""),
                attrs: { type: "button", "aria-pressed": on ? "true" : "false",
                         title: f.id === "never" ? "Peers that have never completed a handshake"
                              : f.id === "stale" ? "Last handshake more than " + Math.round(STALE_SECS / 60) + " minutes ago"
                              : f.id === "ok" ? "Handshake within " + Math.round(STALE_SECS / 60) + " minutes"
                              : "Every peer" },
                text: f.label + " (" + counts[f.id] + ")" });
            c.addEventListener("click", function () {
                flt.status = f.id; saveFlt(iface.name); renderHost();
            });
            chips.appendChild(c);
        });
        bar.appendChild(chips);

        var txt = el("input", { cls: "wg-input wg-filter",
            attrs: { type: "search", placeholder: "Filter: key, endpoint or IP",
                     "aria-label": "Filter peers by public key, endpoint or allowed IP",
                     "data-wg-focus": "filter:" + iface.name,
                     title: "Case-insensitive substring of the public key, the endpoint or an allowed IP, " +
                            "e.g. 10.8.0.1 or 203.0.113." } });
        txt.value = flt.text;
        txt.addEventListener("input", function () {
            flt.text = txt.value; saveFlt(iface.name); renderHost();
        });
        bar.appendChild(txt);

        var shown = filterPeers(iface.peers, flt);
        var info = el("span", { cls: "wg-subtle wg-toolbar-info",
            text: "Showing " + shown.length + " of " + iface.peers.length });
        bar.appendChild(info);

        if (flt.status !== "all" || flt.text) {
            var clr = el("button", { cls: "wg-btn sm", attrs: { type: "button" }, text: "Clear filter" });
            clr.addEventListener("click", function () {
                flt.status = "all"; flt.text = ""; saveFlt(iface.name); renderHost();
            });
            bar.appendChild(clr);
        }

        var rm = el("button", { cls: "wg-btn danger sm", attrs: { type: "button" },
            text: "Remove selected (" + nSel + ")",
            title: "Select rows with the checkboxes below (the header box selects every row shown)." });
        rm.disabled = nSel === 0;
        rm.addEventListener("click", function () {
            var keys = selectedKeys(sel);
            var peers = iface.peers.filter(function (p) { return keys.indexOf(p.publicKey) >= 0; });
            var clients = (window.WGClient && typeof WGClient.clients === "function")
                ? WGClient.clients() : [];
            schemaForm(bulkRemoveSchema(iface.name, peers, clients));
        });
        bar.appendChild(el("span", { cls: "wg-actions" }, rm));
        return bar;
    }

    function interfaceCard(iface, link, extras, managed) {
        var card = el("div", { cls: "wg-card" });

        var head = el("div", { cls: "wg-card-head" });
        head.appendChild(el("span", { cls: "name", text: iface.name }));
        head.appendChild(linkStatePill(link));

        var n = iface.peers.length;
        var bad = iface.peers.filter(function (p) {
            return handshakeHealth(p.handshake).kind !== "ok";
        }).length;
        head.appendChild(pill(n + (n === 1 ? " peer" : " peers")));
        if (n && bad) head.appendChild(pill(bad + " needing attention", "warn"));
        else if (n)   head.appendChild(pill("all peers healthy", "ok"));

        card.appendChild(head);

        var dl = el("dl", { cls: "wg-dl" });
        function row(term, value) {
            dl.appendChild(el("dt", { text: term }));
            dl.appendChild(typeof value === "string"
                ? el("dd", { cls: "mono", text: value })
                : el("dd", {}, value));
        }

        row("Public key", keyNode(iface.publicKey));
        row("Listen port", iface.listenPort || "—");
        row("Addresses", (link && link.addrs.length) ? link.addrs.join(", ") : "—");
        if (link && link.mtu) row("MTU", String(link.mtu));
        if (link && link.operstate) row("Link state", link.operstate);
        if (iface.fwmark && iface.fwmark !== "off") row("fwmark", iface.fwmark);
        (extras || []).forEach(function (e) { row(e[0], e[1]); });

        card.appendChild(el("div", { cls: "wg-card-body" }, dl));
        if (managed) {
            card.appendChild(peerToolbar(iface));
            card.appendChild(peerTable(shownPeers(iface), iface.name, managed, bulkCtxFor(iface)));
            if (window.WGClient && typeof WGClient.trashNode === "function")
                card.appendChild(WGClient.trashNode({ iface: iface.name, compact: true,
                                                      rerender: renderHost,
                                                      onChange: function () { poll(true); } }));
        } else {
            card.appendChild(peerTable(iface.peers, iface.name, managed));
        }
        return card;
    }

    function nmNodeFor(device) {
        var nm = state.nm.filter(function (c) { return c.device === device; })[0];
        if (!nm) return null;
        return el("span", {},
            el("span", { cls: "mono", text: nm.name }),
            document.createTextNode(" "),
            pill(nm.state || "unknown", nm.state === "activated" ? "ok" : "warn"),
            document.createTextNode(" "),
            el("span", { cls: "wg-subtle", text: nm.type + " · " + nm.uuid }));
    }

    function renderHost() {
        var focus = captureFocus();
        renderHostInner();
        restoreFocus(focus);
    }

    /* The 5 s repaint rebuilds the DOM; keep the caret in the filter box. */
    function captureFocus() {
        var ae = document.activeElement;
        if (!ae || !ae.getAttribute) return null;
        var id = ae.getAttribute("data-wg-focus");
        return id ? { id: id, start: ae.selectionStart, end: ae.selectionEnd } : null;
    }

    function restoreFocus(f) {
        if (!f) return;
        var box = $("wg-host-body");
        var found = null;
        (function walk(n) {
            if (found || !n) return;
            if (n.getAttribute && n.getAttribute("data-wg-focus") === f.id) { found = n; return; }
            (n.children || []).forEach ? Array.prototype.forEach.call(n.children || [], walk) : null;
        })(box);
        if (!found) return;
        if (found.focus) found.focus();
        try { if (f.start !== null && f.start !== undefined) found.setSelectionRange(f.start, f.end); }
        catch (e) { /* not a text input */ }
    }

    function renderHostInner() {
        var box = $("wg-host-body");
        clear(box);

        if (state.host.ifaces.length) {
            state.host.ifaces.forEach(function (iface) {
                var extras = [];
                var nm = nmNodeFor(iface.name);
                if (nm) extras.push(["NetworkManager", nm]);
                box.appendChild(interfaceCard(iface, state.host.addrs[iface.name], extras, true));
            });
            return;
        }

        /*
         * Unprivileged fallback: `wg show interfaces` and `ip addr` both work
         * without root, so show the interface and say exactly what is missing
         * rather than rendering an empty page.
         */
        var names = state.host.list;
        if (!names.length)
            names = Object.keys(state.host.addrs).filter(function (n) { return /^wg/.test(n); });

        if (!names.length) {
            box.appendChild(el("div", { cls: "wg-empty",
                text: state.host.err
                    ? "No host WireGuard interface data available."
                    : "No WireGuard interfaces are present on this host." }));
            if (state.host.err)
                box.appendChild(el("div", { cls: "wg-inline-err", text: state.host.err }));
            return;
        }

        names.forEach(function (name) {
            var link = state.host.addrs[name];
            var head = el("div", { cls: "wg-card-head" },
                el("span", { cls: "name", text: name }),
                linkStatePill(link),
                pill("limited data", "warn"));

            var dl = el("dl", { cls: "wg-dl" });
            dl.appendChild(el("dt", { text: "Addresses" }));
            dl.appendChild(el("dd", { cls: "mono",
                text: (link && link.addrs.length) ? link.addrs.join(", ") : "—" }));
            if (link && link.mtu) {
                dl.appendChild(el("dt", { text: "MTU" }));
                dl.appendChild(el("dd", { cls: "mono", text: String(link.mtu) }));
            }
            var nm = nmNodeFor(name);
            if (nm) {
                dl.appendChild(el("dt", { text: "NetworkManager" }));
                dl.appendChild(el("dd", {}, nm));
            }

            var body = el("div", { cls: "wg-card-body" }, dl,
                el("p", { cls: "wg-hint",
                    text: "Public key, peers, handshakes and transfer counters come from " +
                          "“wg show”, which the kernel restricts to root. Enable " +
                          "administrative access to see them." }));

            box.appendChild(el("div", { cls: "wg-card" }, head, body));
        });
    }

    function renderEasy() {
        var box = $("wg-easy-body");
        clear(box);

        if (!siteCfg.loaded) return;
        if (!EASY_CONTAINER) {
            box.appendChild(el("div", { cls: "wg-empty",
                text: "Not configured. Set WG_EASY_CONTAINER (and optionally WG_EASY_UI, " +
                      "WG_EASY_LAN_IP) in this plugin's .env to monitor a wg-easy container." }));
            return;
        }

        var ps = state.easy.ps;

        var head = el("div", { cls: "wg-card-head" },
            el("span", { cls: "name", text: EASY_CONTAINER }),
            ps ? pill(ps.state || "unknown", ps.state === "running" ? "ok" : "bad")
               : pill("not readable", "warn"),
            EASY_UI ? el("a", { attrs: { href: EASY_UI, target: "_blank", rel: "noopener noreferrer" },
                      text: "Open wg-easy admin UI ↗",
                      title: "Opens " + EASY_UI + " in a new tab" }) : null);

        var dl = el("dl", { cls: "wg-dl" });
        function row(term, value, mono) {
            dl.appendChild(el("dt", { text: term }));
            dl.appendChild(typeof value === "string"
                ? el("dd", { cls: mono ? "mono" : "", text: value })
                : el("dd", {}, value));
        }

        if (ps) {
            row("Image", ps.image, true);
            row("Status", ps.status || "—");
            if (ps.runningFor) row("Started", ps.runningFor);
        }
        var eth = state.easy.addrs["eth0"];
        row("Container LAN address",
            (eth && eth.addrs.length) ? eth.addrs.join(", ")
                : (siteCfg.WG_EASY_LAN_IP ? siteCfg.WG_EASY_LAN_IP + " (configured)" : "—"), true);
        if (EASY_UI)
            row("Admin UI", el("a", { attrs: { href: EASY_UI, target: "_blank",
                                               rel: "noopener noreferrer" },
                                      cls: "mono", text: EASY_UI }));
        row("Runtime", "rootful Podman container");

        var body = el("div", { cls: "wg-card-body" }, dl);
        if (!ps) {
            body.appendChild(el("p", { cls: "wg-hint",
                text: state.easy.denied
                    ? "The container is rootful, so it is invisible to an unprivileged " +
                      "podman. Enable administrative access to inspect it."
                    : "The container was not found by podman." }));
            if (state.easy.psErr)
                body.appendChild(el("div", { cls: "wg-inline-err", text: state.easy.psErr }));
        }

        box.appendChild(el("div", { cls: "wg-card" }, head, body));

        if (state.easy.ifaces.length) {
            state.easy.ifaces.forEach(function (iface) {
                box.appendChild(interfaceCard(iface, state.easy.addrs[iface.name],
                    [["Namespace", "inside container " + EASY_CONTAINER]]));
            });
        } else {
            box.appendChild(el("div", { cls: "wg-empty",
                text: state.easy.denied
                    ? "Reading the container's WireGuard state needs administrative access."
                    : (state.easy.err
                        ? "Could not read WireGuard state inside the container."
                        : "The container reports no WireGuard interfaces.") }));
            if (state.easy.err && !state.easy.denied)
                box.appendChild(el("div", { cls: "wg-inline-err", text: state.easy.err }));
        }
    }

    function renderNat() {
        var box = $("wg-nat-body");
        clear(box);

        if (!siteCfg.loaded) return;

        var head = el("div", { cls: "wg-card-head" },
            el("span", { cls: "name", text: "IPv4 forwarding" }));
        if (state.nat && state.nat.ipForward !== null)
            head.appendChild(pill("ip_forward=" + state.nat.ipForward,
                                  state.nat.ipForward === "1" ? "ok" : "bad"));

        var body = el("div", { cls: "wg-card-body" });
        body.appendChild(el("p", { cls: "wg-hint",
            text: routedItems().length
                ? "Only rules naming the WireGuard interface or one of the configured " +
                  "routed subnets (" + routedItems().join(", ") + ") are listed."
                : "Not configured. Set WG_ROUTED_SUBNETS in this plugin's .env (comma-separated " +
                  "CIDRs or interface names) to list the forwarding and NAT rules for them." }));

        if (!routedItems().length) {
            /* nothing to filter by: show only the sysctl state, not the whole firewall */
        } else if (!state.nat) {
            body.appendChild(el("div", { cls: "wg-empty", text: "Firewall rules not read yet." }));
        } else {
            [["FORWARD (filter table)", state.nat.forward],
             ["POSTROUTING (nat table)", state.nat.postrouting]].forEach(function (pair) {
                var sec = pair[1];
                if (sec.error) {
                    body.appendChild(el("h3", { cls: "wg-subtle", text: pair[0] }));
                    body.appendChild(el("div", { cls: "wg-empty",
                        text: isPermissionError(sec.error)
                            ? "Reading iptables needs administrative access."
                            : "Could not read these rules." }));
                    body.appendChild(el("div", { cls: "wg-inline-err", text: sec.error }));
                    return;
                }
                var rules = sec.rules.filter(isWgRule);
                body.appendChild(el("h3", { cls: "wg-subtle",
                    text: pair[0] + " — " + rules.length + " WireGuard-related rule" +
                          (rules.length === 1 ? "" : "s") +
                          " of " + sec.rules.length + " total" }));
                body.appendChild(rules.length
                    ? el("pre", { cls: "wg-rules", text: rules.join("\n") })
                    : el("div", { cls: "wg-empty", text: "No matching rules." }));
            });
        }

        box.appendChild(el("div", { cls: "wg-card" }, head, body));
    }

    function renderUnits() {
        var box = $("wg-units-body");
        clear(box);

        if (!state.units.length) {
            box.appendChild(el("div", { cls: "wg-empty",
                text: state.unitsErr ? "Unit states could not be read."
                                     : "No unit data yet." }));
        } else {
            var hrow = el("tr");
            ["Unit", "Description", "Active", "Sub-state", "Enablement"].forEach(function (h) {
                hrow.appendChild(el("th", { text: h }));
            });
            var table = el("table", { cls: "wg-table" }, el("thead", {}, hrow));

            var tbody = el("tbody");
            state.units.forEach(function (u) {
                var tr = el("tr");
                tr.appendChild(el("td", { cls: "mono nowrap", text: u.Id }));

                var descCell = el("td", { text: u.Description || "" });
                /*
                 * wg0 is an NM/netplan tunnel on this host, so wg-quick@wg0
                 * being dead is correct, not a fault. Say so rather than
                 * painting it red.
                 */
                if (/^wg-quick@/.test(u.Id) && u.ActiveState !== "active")
                    descCell.appendChild(el("div", { cls: "wg-hint",
                        text: "Not running — fine if this tunnel is brought up by NetworkManager, " +
                              "netplan or systemd-networkd instead." }));
                tr.appendChild(descCell);

                var neutral = /^wg-quick@/.test(u.Id);
                var good = (u.ActiveState === "active");
                tr.appendChild(el("td", { cls: "nowrap" },
                    pill(u.ActiveState || "?", good ? "ok" : (neutral ? "" : "bad"))));
                tr.appendChild(el("td", { cls: "nowrap mono", text: u.SubState || "—" }));
                tr.appendChild(el("td", { cls: "nowrap mono", text: u.UnitFileState || "—" }));
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            box.appendChild(el("div", { cls: "wg-card" },
                               el("div", { cls: "wg-table-wrap" }, table)));
        }

        var wgConns = state.nm.filter(function (c) {
            return c.type === "wireguard" || (NM_CONNECTION && c.name === NM_CONNECTION) ||
                   /^wg/.test(c.device || "");
        });
        if (!wgConns.length) return;

        var hr2 = el("tr");
        ["NetworkManager connection", "Type", "Device", "State", "UUID"].forEach(function (h) {
            hr2.appendChild(el("th", { text: h }));
        });
        var t2 = el("table", { cls: "wg-table" }, el("thead", {}, hr2));

        var tb2 = el("tbody");
        wgConns.forEach(function (c) {
            var tr = el("tr");
            tr.appendChild(el("td", { cls: "mono nowrap", text: c.name }));
            tr.appendChild(el("td", { cls: "mono nowrap", text: c.type }));
            tr.appendChild(el("td", { cls: "mono nowrap", text: c.device || "—" }));
            tr.appendChild(el("td", { cls: "nowrap" },
                pill(c.state || "inactive", c.state === "activated" ? "ok" : "warn")));
            tr.appendChild(el("td", { cls: "mono", text: c.uuid }));
            tb2.appendChild(tr);
        });
        t2.appendChild(tb2);
        box.appendChild(el("div", { cls: "wg-card" }, el("div", { cls: "wg-table-wrap" }, t2)));
    }

    function render() {
        ageWidgets = [];              /* rebuilt by peerTable() below */
        renderTopbar();
        renderBanner();
        renderSummary();
        renderHost();
        renderEasy();
        renderNat();
        renderUnits();
    }

    /* ------------------------------------------------------------------ *
     * Boot
     * ------------------------------------------------------------------ */

    function boot() {
        $("wg-refresh").addEventListener("click", function () { poll(true); });
        $("wg-auto").addEventListener("change", schedule);
        document.addEventListener("visibilitychange", function () {
            if (!document.hidden && $("wg-auto").checked) poll(false);
        });

        try {
            if (window.cockpit && cockpit.transport && cockpit.transport.host)
                $("wg-host").textContent = cockpit.transport.host;
        } catch (e) { /* not fatal */ }

        render();
        poll(true);
        schedule();

        /*
         * The client manager is a separate module (wgclient.js) - the only part
         * of this page that manages CLIENT configs (the schema modals above
         * manage host peers). Guarded: if it failed to load, the rest of the
         * page must still work.
         */
        try {
            if (window.WGClient)
                WGClient.render(document.getElementById("wg-clients"), { heading: false });
            else
                document.getElementById("wg-clients").textContent =
                    "Client management did not load (wgclient.js missing).";
        } catch (e) {
            document.getElementById("wg-clients").textContent =
                "Client management failed to start: " + e;
        }

        /* Handshake ages must keep ticking between polls. */
        window.setInterval(function () {
            if (!document.hidden && !inFlight && state.lastUpdate) refreshAges();
        }, 1000);
    }

    /* Pure helpers, exported so the headless gjs tests can drive them. */
    window.WGPeers = { compute: {
        filterCounts: filterCounts, filterPeers: filterPeers,
        pruneSelection: pruneSelection, setAllShown: setAllShown, selectedKeys: selectedKeys,
        chunk: chunk, matchClients: matchClients, buildBulkCommands: buildBulkCommands,
        keySummary: keySummary, bulkRemoveSchema: bulkRemoveSchema,
        peerRemoveSchema: peerRemoveSchema, handshakeHealth: handshakeHealth,
        buildSections: buildSections,
        parseSections: parseSections,
        parseRc: parseRc
    } };

    if (document.readyState === "loading")
        document.addEventListener("DOMContentLoaded", boot);
    else
        boot();
})();
