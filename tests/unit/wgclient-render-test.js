/*
 * wgclient-render-test.js - headless render harness for the REAL shipped
 * wgclient.js at the repo root, run under gjs (no browser, no cockpit).
 *
 *     gjs tests/unit/wgclient-render-test.js
 *
 * A minimal DOM shim plus a fake cockpit.spawn drive the full UI:
 *   - `wg-admin schema` answers with schema-fixture.json, the
 *     contract-exact sample schema (test-only: the live UI always calls
 *     the real verb);
 *   - every other verb answers with contract-shaped canned JSON.
 *
 * What is asserted:
 *   1. every schema control type renders as the right element with the
 *      right attributes (and ip_forward, cidr-less, is NOT a route toggle)
 *   2. all six `when` operators fire; non-listed operators are rejected
 *   3. the recommendations panel reacts to a destination toggle flip,
 *      resolves <state> from routing-status, and its "Enable now" button
 *      calls routing-set and re-checks
 *   4. the IPAM panel renders (incl. the exact "MAC / WG key" column),
 *      the scan flow shows progress + summary, and reused:true from
 *      new-client renders the prominent warning banner
 *   5. the package panel renders five OS tabs, instructions above files,
 *      the undo callout, and masks the private key until revealed
 *   6. the config viewer renders its QR as a scannable <img> bitmap built
 *      from the helper's PNG data URL, never a <pre> of text art
 *   7. a Cockpit problem code is attributed to Cockpit, never to wg-admin
 */
"use strict";

const GLib = imports.gi.GLib;
const System = imports.system;

/* ------------------------------------------------------------------ *
 * Locate the shipped sources relative to this script
 * ------------------------------------------------------------------ */

const HERE = GLib.path_get_dirname(System.programInvocationName);
const SRC_DIR = GLib.canonicalize_filename(HERE + "/../..", null);

function readFile(path) {
    const [ok, bytes] = GLib.file_get_contents(path);
    if (!ok) throw new Error("cannot read " + path);
    return new TextDecoder().decode(bytes);
}

const WGCLIENT_SRC = readFile(SRC_DIR + "/wgclient.js");
const FIXTURE_TEXT = readFile(SRC_DIR + "/schema-fixture.json");
JSON.parse(FIXTURE_TEXT);   /* the fixture itself must be valid JSON */

/* ------------------------------------------------------------------ *
 * pty-wrapper adapter. The shipped page runs wg-admin as
 *   cockpit.spawn(["/bin/sh","-c",ADMIN_RUN,"sh",bin,verb,...], {pty:true,err:"out"})
 * (see the FD LEAK note in wgclient.js). The fakes below are written in terms
 * of the plain argv [bin, verb, ...]; every `globalThis.cockpit = fake`
 * assignment is routed through this adapter, which unwraps the argv and
 * re-encodes the fake's resolve/reject the way the shell wrapper would.
 * ------------------------------------------------------------------ */
let _cockpit;
function adaptCockpit(fake) {
    if (!fake || typeof fake.spawn !== "function") return fake;
    return {
        spawn(argv, opts) {
            if (!(argv[0] === "/bin/sh" && argv[3] === "sh")) return fake.spawn(argv, opts);
            if (!opts || opts.pty !== true || opts.err === "message" || opts.err === undefined)
                leakyOpts.push(argv.slice(4).join(" "));
            return fake.spawn(argv.slice(4), opts).then(
                out => String(out) + "\n@@ERR@@\n\n@@RC@@0\n",
                err => {
                    if (err && err.problem) throw err;       /* a Cockpit-level failure */
                    return "\n@@ERR@@\n" + ((err && err.message) || "") + "\n@@RC@@" +
                           ((err && err.exit_status) || 1) + "\n";
                });
        }
    };
}
const leakyOpts = [];
Object.defineProperty(globalThis, "cockpit", {
    configurable: true,
    get() { return _cockpit; },
    set(v) { _cockpit = adaptCockpit(v); }
});

/* ------------------------------------------------------------------ *
 * Assertion bookkeeping
 * ------------------------------------------------------------------ */

let passes = 0, fails = 0;
const failures = [];

function ok(cond, label) {
    if (cond) { passes++; print("  PASS  " + label); }
    else      { fails++; failures.push(label); print("  FAIL  " + label); }
}

function section(t) { print("\n== " + t + " =="); }

/* ------------------------------------------------------------------ *
 * DOM shim - just enough for wgclient.js
 * ------------------------------------------------------------------ */

function makeText(t) {
    const n = { children: [], parentNode: null, isText: true, _text: String(t) };
    Object.defineProperty(n, "textContent", {
        get() { return this._text; },
        set(v) { this._text = String(v); }
    });
    return n;
}

function makeNode(tag) {
    const node = {
        tag: String(tag).toLowerCase(),
        children: [],
        parentNode: null,
        attrs: {},
        listeners: {},
        _text: "",
        className: "",
        value: "",
        checked: false,
        disabled: false,
        style: {},
        setAttribute(k, v) {
            this.attrs[k] = String(v);
            if (k === "value") this.value = String(v);
        },
        getAttribute(k) { return (k in this.attrs) ? this.attrs[k] : null; },
        appendChild(c) {
            if (c.parentNode) c.parentNode.removeChild(c);
            c.parentNode = this;
            this.children.push(c);
            return c;
        },
        removeChild(c) {
            const i = this.children.indexOf(c);
            if (i >= 0) this.children.splice(i, 1);
            c.parentNode = null;
            return c;
        },
        insertBefore(n, ref) {
            if (n.parentNode) n.parentNode.removeChild(n);
            const i = ref ? this.children.indexOf(ref) : -1;
            if (i < 0) this.children.push(n);
            else this.children.splice(i, 0, n);
            n.parentNode = this;
            return n;
        },
        addEventListener(t, fn) {
            (this.listeners[t] = this.listeners[t] || []).push(fn);
        },
        removeEventListener() {},
        click() { fire(this, "click"); },
        select() {}
    };
    Object.defineProperty(node, "firstChild", {
        get() { return this.children.length ? this.children[0] : null; }
    });
    Object.defineProperty(node, "textContent", {
        get() {
            let s = this._text;
            this.children.forEach(c => { s += c.textContent; });
            return s;
        },
        set(v) { this.children = []; this._text = String(v); }
    });
    return node;
}

function fire(node, type, extra) {
    const ls = (node.listeners && node.listeners[type]) ? node.listeners[type].slice() : [];
    const ev = Object.assign({ type, target: node, preventDefault() {} }, extra || {});
    ls.forEach(fn => fn(ev));
}

/* tree helpers */
function all(root, pred, out) {
    out = out || [];
    if (pred(root)) out.push(root);
    (root.children || []).forEach(c => all(c, pred, out));
    return out;
}
function flat(root, out) {
    out = out || [];
    out.push(root);
    (root.children || []).forEach(c => flat(c, out));
    return out;
}
function hasClass(n, c) {
    return typeof n.className === "string" &&
           (" " + n.className + " ").indexOf(" " + c + " ") >= 0;
}
function byClass(root, c) { return all(root, n => hasClass(n, c)); }
function byTag(root, t) { return all(root, n => n.tag === t); }
function inputsOfType(root, t) {
    return all(root, n => n.tag === "input" && n.getAttribute &&
                          n.getAttribute("type") === t);
}
function buttonExact(root, label) {
    return all(root, n => n.tag === "button" && n.textContent === label);
}
function buttonContaining(root, label) {
    return all(root, n => n.tag === "button" && n.textContent.indexOf(label) >= 0);
}
function textOf(n) { return n ? String(n.textContent) : ""; }

/* ------------------------------------------------------------------ *
 * Globals the shipped file expects (window === globalThis)
 * ------------------------------------------------------------------ */

/* gjs already exposes `window` as a read-only alias of globalThis, which is
   exactly what the shipped file expects; only define it if absent. */
if (typeof globalThis.window === "undefined") {
    try { globalThis.window = globalThis; } catch (e) { /* alias exists */ }
}
if (globalThis.window !== globalThis)
    throw new Error("window is not globalThis; the shim cannot work here");
globalThis.document = {
    createElement: makeNode,
    createTextNode: makeText,
    body: makeNode("body"),
    getElementById() { return null; },
    execCommand() { return false; }
};
globalThis.__blobs = [];
globalThis.Blob = function (parts) {
    this.content = parts.map(String).join("");
    globalThis.__blobs.push(this);
};
globalThis.URL = {
    createObjectURL() { return "blob:test"; },
    revokeObjectURL() {}
};

/* ------------------------------------------------------------------ *
 * Fake cockpit - contract-shaped canned replies, mutable routing state
 * ------------------------------------------------------------------ */

const calls = [];
const superuserViolations = [];

const fakeState = {
    ipForward: true,
    lanPresent: false
};

const CATALOGUE = {
    networks: [
        { id: "tunnel",     cidr: "172.16.0.0/24", description: "the WireGuard tunnel itself" },
        { id: "lan",        cidr: "192.168.2.0/24", description: "the physical LAN behind bridge0" },
        { id: "lab",        cidr: "172.16.4.0/24", description: "lab network" },
        { id: "static-edt", cidr: "172.15.4.0/24", description: "podman static network" },
        { id: "full",       cidr: "0.0.0.0/0",     description: "default route through the tunnel" },
        { id: "ip_forward", cidr: "",              description: "routing-set control id, not a destination" }
    ],
    presets: {
        "tunnel-only": ["tunnel"],
        "lab": ["tunnel", "lab", "static-edt"],
        "lan": ["tunnel", "lan"],
        "full": ["full"]
    }
};

const IPAM_STATUS = {
    /* the real wg-admin ipam-status shape: pool is an OBJECT */
    pool: { net: "tunnel", cidr: "172.16.0.0/24", first: "172.16.0.2", last: "172.16.0.254", size: 253 },
    reserved: [
        { ip: "172.16.0.10", name: "printer", mac: "aa:bb:cc:dd:ee:ff", pubkey: "",
          created: "2026-08-01T10:00:00Z", last_seen: "2026-08-30T09:00:00Z" },
        { ip: "172.16.0.7", name: "laptop", mac: "",
          pubkey: "LaptopPubkey00000000000000000000000000000A0=",
          created: "2026-08-02T10:00:00Z", last_seen: "2026-09-01T07:30:00Z" }
    ],
    observed: [
        { ip: "172.16.0.31", mac: "11:22:33:44:55:66", pubkey: "",
          first_seen: "2026-08-10T00:00:00Z", last_seen: "2026-08-29T00:00:00Z",
          source: "arp" }
    ],
    free: ["172.16.0.50", "172.16.0.51"],
    lru: []
};

const CONF_TEXT = "[Interface]\nPrivateKey = SUPERSECRETFIXTUREKEY0000000000000000000000=\n" +
                  "Address = 172.16.0.7/32\nMTU = 1420\n" +
                  "[Peer]\nAllowedIPs = 172.16.0.0/24\n";

/* wg-admin get-config --qr now returns the QR as a base64 PNG data URL (a real
   scannable bitmap), not terminal text art. This is a valid 1x1 PNG - the shape
   is what matters to the renderer. */
const QR_PNG_DATA_URL =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M8AAAMBAQDJ/pLvAAAAAElFTkSuQmCC";

function packageFor(os, name, cfg) {
    return {
        os: os,
        files: [
            { name: name + "-" + cfg + ".conf", mode: "0600", content: CONF_TEXT },
            { name: (os === "windows") ? "install.ps1" : "install.sh", mode: "0755",
              content: "#!/bin/sh\necho install for " + os + "\n" }
        ],
        instructions: "1. Install WireGuard for " + os + ".\n" +
                      "2. Copy every file of this bundle into one folder.\n" +
                      "3. Run the install script with administrative rights.",
        undo_note: "The down script replays the undo file in reverse; run it " +
                   "before uninstalling so recorded routes are restored."
    };
}

function fakeReply(argv) {
    const verb = argv[1];
    switch (verb) {
    case "catalogue": return CATALOGUE;
    case "list":
        return { clients: [
            { name: "laptop", ip: "172.16.0.7", enabled: true,
              configs: [{ name: "lab",
                          allowed_ips: ["172.16.0.0/24", "172.16.4.0/24"] }] }
        ] };
    case "routing-status":
        return { ip_forward: fakeState.ipForward, rules: [
            { dest: "lan",        iface: "bridge0",       present: fakeState.lanPresent },
            { dest: "lab",        iface: "br-lab",        present: true },
            { dest: "static-edt", iface: "br-static-edt", present: true },
            { dest: "full",       iface: "eno1",          present: false }
        ] };
    case "routing-set":
        if (argv[2] === "lan") fakeState.lanPresent = (argv[3] === "on");
        if (argv[2] === "ip_forward") fakeState.ipForward = (argv[3] === "on");
        return { ok: true, changed: true };
    case "schema": return JSON.parse(FIXTURE_TEXT);
    case "ipam-status": return IPAM_STATUS;
    case "ipam-scan":
        return { scanned: "172.16.4.0/24",
                 alive: [ { ip: "172.16.4.1", mac: "aa:aa:aa:aa:aa:01", rtt_ms: 0.4 },
                          { ip: "172.16.4.2", mac: "aa:aa:aa:aa:aa:02", rtt_ms: 1.2 },
                          { ip: "172.16.4.7", mac: "aa:aa:aa:aa:aa:07", rtt_ms: 9.1 } ],
                 free: ["172.16.4.9", "172.16.4.10"] };
    case "new-client":
        return { name: argv[2], ip: "172.16.0.9", pubkey: "NewClientPub=",
                 reused: true,
                 warning: "The tunnel pool has no free address; reusing the least " +
                          "recently seen 172.16.0.9 (last seen 2026-07-01)." };
    case "get-config": return { conf: CONF_TEXT, qr: QR_PNG_DATA_URL };
    case "client-package": return packageFor(argv[5], argv[2], argv[3]);
    case "ipam-reserve": case "ipam-release":
    case "add-config": case "del-config": case "del-client":
        return { ok: true };
    default:
        return null;
    }
}

function goodCockpit() {
    return {
        spawn(argv, opts) {
            calls.push(argv.slice());
            if (!opts || opts.superuser !== "require")
                superuserViolations.push(argv.join(" "));
            const data = fakeReply(argv);
            if (data === null)
                return Promise.reject({ problem: "", exit_status: 2,
                                        message: "unknown verb " + argv[1] });
            return Promise.resolve(JSON.stringify(data));
        }
    };
}

function deniedCockpit() {
    return {
        spawn(argv, opts) {
            calls.push(argv.slice());
            if (!opts || opts.superuser !== "require")
                superuserViolations.push(argv.join(" "));
            return Promise.reject({ problem: "access-denied", message: "" });
        }
    };
}

/* async settle: give the promise chains a few main-loop turns */
function tick() {
    return new Promise(resolve => {
        GLib.idle_add(GLib.PRIORITY_LOW, () => { resolve(); return GLib.SOURCE_REMOVE; });
    });
}
async function flush(n) {
    for (let i = 0; i < (n || 8); i++) await tick();
}

function loadWGClient() {
    delete globalThis.WGClient;
    (0, eval)(WGCLIENT_SRC);
    return globalThis.WGClient;
}

function callsSince(mark, verb) {
    return calls.slice(mark).filter(a => a[1] === verb);
}

/* ------------------------------------------------------------------ *
 * The tests
 * ------------------------------------------------------------------ */

async function main() {

    /* ============================================================== */
    section("1. schema fixture renders every control type");

    globalThis.cockpit = goodCockpit();
    let WGClient = loadWGClient();
    ok(!!WGClient && typeof WGClient.render === "function",
       "shipped file loads and exports WGClient.render");

    const container = makeNode("div");
    WGClient.render(container, { heading: false });
    await flush();

    ok(superuserViolations.length === 0,
       "every cockpit.spawn used superuser:\"require\" so far");
    ok(["catalogue", "list", "routing-status", "schema", "ipam-status"].every(
           v => calls.some(a => a[1] === v)),
       "load calls all five read verbs (catalogue, list, routing-status, schema, ipam-status)");

    const manage = buttonExact(container, "Manage")[0];
    ok(!!manage, "client card for “laptop” offers a Manage button");
    fire(manage, "click");

    const builder = byClass(container, "wgc-builder")[0];
    ok(!!builder, "opening Manage renders the builder panel");

    /* number */
    const numbers = inputsOfType(builder, "number");
    ok(numbers.length === 2, "two control=number fields render as <input type=number> (mtu, keepalive)");
    const mtuIn = numbers.filter(n => n.getAttribute("min") === "1280")[0];
    ok(!!mtuIn && mtuIn.getAttribute("max") === "1500" && mtuIn.value === "1420",
       "mtu input carries min=1280 max=1500 and the schema default 1420");
    const mtuRow = byClass(builder, "wgc-srow-number")
        .filter(r => inputsOfType(r, "number").indexOf(mtuIn) >= 0)[0];
    ok(!!mtuRow && textOf(mtuRow).indexOf("bytes") >= 0,
       "mtu row shows the unit suffix “bytes”");
    ok(textOf(mtuRow).indexOf("Packet size on the tunnel interface.") >= 0,
       "help text renders under the mtu control");

    /* text + pattern */
    const dnsIn = all(builder, n => n.tag === "input" &&
                      n.getAttribute("placeholder") === "172.16.0.1")[0];
    ok(!!dnsIn && dnsIn.getAttribute("type") === "text",
       "control=text (dns) renders as a text input with its placeholder");

    /* select */
    const sels = byTag(builder, "select");
    ok(sels.length === 1, "control=select renders exactly one native <select>");
    ok(sels.length && byTag(sels[0], "option").length === 3 && sels[0].value === "auto",
       "select has the 3 schema options and the default value “auto”");

    /* radio */
    const radios = inputsOfType(builder, "radio");
    ok(radios.length === 3, "control=radio renders a 3-option radio group");
    ok(radios.filter(r => r.checked).length === 1 &&
       radios.filter(r => r.checked)[0].getAttribute("value") === "none",
       "exactly the default radio option (“none”) is checked");
    ok(radios.every(r => r.getAttribute("name") === radios[0].getAttribute("name")),
       "all radio inputs share one group name");

    /* cidr-set: catalogue-fed toggle grid, cidr-less ids filtered */
    const grid = byClass(builder, "wgc-toggles")[0];
    ok(!!grid, "control=cidr-set renders the destination toggle grid");
    const gridBoxes = inputsOfType(grid, "checkbox");
    ok(gridBoxes.length === 5,
       "grid has 5 route toggles (tunnel, lan, lab, static-edt, full)");
    ok(byClass(grid, "wgc-toggle-id").every(n => textOf(n) !== "ip_forward"),
       "ip_forward (cidr \"\") is NOT rendered as a route toggle");
    const idOf = box => textOf(byClass(box.parentNode, "wgc-toggle-id")[0]);
    const tunnelBox = gridBoxes.filter(b => idOf(b) === "tunnel")[0];
    ok(!!tunnelBox && tunnelBox.checked,
       "the schema default routes [\"tunnel\"] pre-checks the tunnel toggle");

    /* toggle (ip_forward, live) */
    const togRow = byClass(builder, "wgc-srow-toggle")
        .filter(r => textOf(r).indexOf("IPv4 forwarding") >= 0)[0];
    ok(!!togRow, "ip_forward appears in the routing group as a toggle field");
    ok(inputsOfType(togRow, "checkbox").length === 1 &&
       inputsOfType(togRow, "checkbox")[0].checked,
       "ip_forward toggle is a checkbox reflecting live routing-status (on)");
    ok(all(togRow, n => hasClass(n, "pill") && n.textContent === "on").length === 1,
       "ip_forward toggle row carries an “on” state pill");
    ok(all(togRow, n => hasClass(n, "pill") && n.textContent === "live").length === 1,
       "ip_forward toggle is marked live (backed by routing-set, applies immediately)");

    /* readonly */
    const roRow = byClass(builder, "wgc-srow-readonly")[0];
    ok(!!roRow && textOf(roRow).indexOf("FIXTUREServerPubkey") >= 0,
       "control=readonly renders label + value row (server public key visible)");

    /* password-reveal */
    const secretVal = "FIXTUREPresharedKeySECRET0000000000000000000=";
    const secRow = byClass(builder, "wgc-srow-password-reveal")[0];
    ok(!!secRow, "control=password-reveal renders its row");
    ok(textOf(builder).indexOf(secretVal) < 0 && textOf(secRow).indexOf("•") >= 0,
       "password-reveal value is masked: the secret is NOT in the DOM text");
    const revealBtn = buttonExact(secRow, "Reveal")[0];
    ok(!!revealBtn, "password-reveal offers a Reveal button");
    fire(revealBtn, "click");
    ok(textOf(secRow).indexOf(secretVal) >= 0, "clicking Reveal shows the value");
    fire(revealBtn, "click");
    ok(textOf(secRow).indexOf(secretVal) < 0, "clicking again masks it back");

    /* text pattern validation on input, using breaks_when_wrong */
    dnsIn.value = "not-an-ip";
    fire(dnsIn, "input");
    let dnsRow = byClass(builder, "wgc-srow-text")
        .filter(r => inputsOfType(r, "text").indexOf(dnsIn) >= 0)[0];
    ok(textOf(byClass(dnsRow, "wgc-srow-err")[0])
           .indexOf("wg-quick fail to bring the interface up") >= 0,
       "invalid text shows a red hint carrying breaks_when_wrong");
    dnsIn.value = "172.16.0.1";
    fire(dnsIn, "input");
    ok(textOf(byClass(dnsRow, "wgc-srow-err")[0]) === "",
       "a valid value clears the hint");

    /* number range validation, using breaks_when_wrong */
    mtuIn.value = "9000";
    fire(mtuIn, "input");
    ok(textOf(byClass(mtuRow, "wgc-srow-err")[0]).indexOf("Maximum is 1500") >= 0 &&
       textOf(byClass(mtuRow, "wgc-srow-err")[0]).indexOf("TCP hangs") >= 0,
       "out-of-range number shows min/max hint + breaks_when_wrong");
    mtuIn.value = "1420";
    fire(mtuIn, "input");
    ok(textOf(byClass(mtuRow, "wgc-srow-err")[0]) === "",
       "back in range clears the hint");
    await flush();

    /* ============================================================== */
    section("2. the six `when` operators - and only those six");

    const C = WGClient.compute;
    const get = vals => (id => vals[id]);

    ok(C.evalWhen({ field: "routes", contains_any: ["lan", "full"] },
                  get({ routes: ["tunnel", "lan"] })).fire === true &&
       C.evalWhen({ field: "routes", contains_any: ["lan", "full"] },
                  get({ routes: ["tunnel"] })).fire === false,
       "contains_any fires on intersection, not otherwise");
    ok(C.evalWhen({ field: "keepalive", equals: 0 }, get({ keepalive: "0" })).fire === true &&
       C.evalWhen({ field: "keepalive", equals: 0 }, get({ keepalive: "25" })).fire === false,
       "equals fires (numeric coercion: \"0\" equals 0)");
    ok(C.evalWhen({ field: "dns_mode", not_equals: "none" }, get({ dns_mode: "tunnel" })).fire === true &&
       C.evalWhen({ field: "dns_mode", not_equals: "none" }, get({ dns_mode: "none" })).fire === false,
       "not_equals fires on difference");
    ok(C.evalWhen({ field: "mtu", gt: 1420 }, get({ mtu: "1500" })).fire === true &&
       C.evalWhen({ field: "mtu", gt: 1420 }, get({ mtu: "1420" })).fire === false,
       "gt fires strictly above");
    ok(C.evalWhen({ field: "mtu", lt: 1320 }, get({ mtu: "1280" })).fire === true &&
       C.evalWhen({ field: "mtu", lt: 1320 }, get({ mtu: "1320" })).fire === false,
       "lt fires strictly below");
    ok(C.evalWhen({ field: "ip_forward", truthy: true }, get({ ip_forward: true })).fire === true &&
       C.evalWhen({ field: "ip_forward", truthy: true }, get({ ip_forward: false })).fire === false &&
       C.evalWhen({ field: "ip_forward", truthy: false }, get({ ip_forward: false })).fire === true,
       "truthy compares the field's truthiness against the operand");

    const rej = C.evalWhen({ field: "mtu", matches: "^14" }, get({ mtu: "1420" }));
    ok(rej.ok === false && rej.fire === false && rej.reason.indexOf("matches") >= 0,
       "a non-listed operator (matches) is rejected by name, never evaluated");
    ok(C.evalWhen({ field: "mtu", gt: 1, lt: 2 }, get({ mtu: "1.5" })).ok === false,
       "two operators in one `when` are rejected");
    ok(C.evalWhen({ field: "mtu" }, get({ mtu: "1420" })).ok === false,
       "`when` with no operator is rejected");

    const firing = C.recoFiring(
        [{ id: "a", when: { field: "x", truthy: true }, level: "info", text: "t", check: "" },
         { id: "b", when: { field: "x", regex: "y" }, level: "info", text: "t", check: "" }],
        get({ x: 1 }));
    ok(firing.firing.length === 1 && firing.firing[0].id === "a" &&
       firing.rejected.length === 1 && firing.rejected[0].reco.id === "b",
       "recoFiring separates firing recommendations from rejected ones");

    /* ============================================================== */
    section("3. recommendations react to a toggle flip, resolve live state, fix on click");

    let recoBox = byClass(builder, "wgc-reco-wrap")[0];
    ok(!!recoBox, "builder renders the recommendations box");
    ok(textOf(recoBox).indexOf("Forwarding is enabled host-wide") >= 0,
       "truthy reco (forward-on) fires with routes=[tunnel] already");
    ok(textOf(recoBox).indexOf("masquerade") < 0,
       "needs-nat-lan does NOT fire while lan is unselected");

    const lanBox = gridBoxes.filter(b => idOf(b) === "lan")[0];
    ok(!!lanBox, "grid has the lan toggle");
    const markFlip = calls.length;
    lanBox.checked = true;
    fire(lanBox, "change");

    ok(textOf(recoBox).indexOf("Routing to the LAN needs masquerade") >= 0,
       "flipping the lan toggle makes needs-nat-lan fire immediately");
    ok(textOf(recoBox).indexOf("It is NOT active.") >= 0,
       "check routing-status:lan resolves <state> to “NOT active” (rule absent)");
    ok(textOf(recoBox).indexOf("needs net.ipv4.ip_forward. It is ACTIVE.") >= 0,
       "check routing-status:ip_forward resolves <state> to “ACTIVE”");
    await flush();
    ok(callsSince(markFlip, "routing-status").length >= 1,
       "the field change re-reads routing-status live");

    const enableBtn = buttonExact(recoBox, "Enable now")[0];
    ok(!!enableBtn, "warn-level reco with a NOT-active check offers “Enable now”");
    const markFix = calls.length;
    fire(enableBtn, "click");
    await flush();
    ok(calls.slice(markFix).some(a => a[1] === "routing-set" && a[2] === "lan" && a[3] === "on"),
       "Enable now calls `routing-set lan on`");
    ok(callsSince(markFix, "routing-status").length >= 1,
       "…then re-checks routing-status");
    recoBox = byClass(builder, "wgc-reco-wrap")[0];
    ok(textOf(recoBox).indexOf("Routing to the LAN needs masquerade") >= 0 &&
       textOf(recoBox).indexOf("It is NOT active.") < 0 &&
       buttonExact(recoBox, "Enable now").length === 0,
       "after the fix the reco shows ACTIVE and the button is gone");

    /* ============================================================== */
    section("4. IPAM panel: table, scan flow, free-IP picker, reuse banner");

    let ipamCard = byClass(container, "wgc-ipam")[0];
    ok(!!ipamCard, "the IPAM card renders");
    const ths = byTag(ipamCard, "th").map(textOf);
    ok(ths.indexOf("IP") >= 0 && ths.indexOf("Name") >= 0 &&
       ths.indexOf("MAC / WG key") >= 0 && ths.indexOf("Last seen") >= 0,
       "reservation table columns are IP, Name, “MAC / WG key” (exact), Last seen");
    ok(textOf(ipamCard).indexOf("[object Object]") < 0 &&
       textOf(ipamCard).indexOf("172.16.0.0/24 (172.16.0.2 – 172.16.0.254)") >= 0,
       "the IPAM header renders the pool object as text, never [object Object]");
    ok(textOf(ipamCard).indexOf("aa:bb:cc:dd:ee:ff") >= 0,
       "an L2 reservation shows its MAC in the identity column");
    ok(textOf(ipamCard).indexOf("LaptopPubkey") >= 0,
       "a tunnel reservation (no MAC) shows its WG public key instead");
    ok(textOf(ipamCard).indexOf("2 reserved · 1 observed · 2 free") >= 0,
       "the summary line reports reserved/observed/free counts");

    /* scan: per-net select, in-progress state, result summary */
    const scanSel = byClass(ipamCard, "wgc-scan")[0] &&
                    byTag(byClass(ipamCard, "wgc-scan")[0], "select")[0];
    ok(!!scanSel && byTag(scanSel, "option").map(textOf).join(",") ===
                    "tunnel,lab,static-edt",
       "scan offers exactly the contract nets tunnel/lab/static-edt");
    scanSel.value = "lab";
    fire(scanSel, "change");
    const markScan = calls.length;
    fire(buttonExact(ipamCard, "Scan")[0], "click");

    ipamCard = byClass(container, "wgc-ipam")[0];       /* repainted */
    const busyBtn = buttonContaining(ipamCard, "Scanning")[0];
    ok(!!busyBtn && busyBtn.disabled,
       "while the scan runs the button reads “Scanning…” and is disabled");
    await flush();
    ok(calls.slice(markScan).some(a => a[1] === "ipam-scan" && a[2] === "--net" && a[3] === "lab"),
       "Scan calls `ipam-scan --net lab` (the selected net)");
    ipamCard = byClass(container, "wgc-ipam")[0];
    ok(textOf(ipamCard).indexOf("3 alive, 2 free") >= 0,
       "the result summary reports N alive, M free");
    ok(callsSince(markScan, "ipam-status").length >= 1,
       "a finished scan re-reads ipam-status (last-seen data changed)");

    /* new-client form: free-IP picker + the mandatory reuse banner */
    fire(buttonExact(container, "Create client")[0], "click");
    const form = byClass(container, "wgc-form-card")[0];
    ok(!!form, "Create client opens the form");
    const nameIn = all(form, n => n.tag === "input" &&
                       n.getAttribute("placeholder") === "laptop")[0];
    const ipPicker = byTag(form, "select")[0];
    const opts = byTag(ipPicker, "option");
    ok(opts.length === 3 && textOf(opts[0]) === "(auto)" && opts[0].value === "" &&
       textOf(opts[1]) === "172.16.0.50" && textOf(opts[2]) === "172.16.0.51",
       "the IP picker offers “(auto)” plus the ipam-status free list");
    ok(ipPicker.value === "", "the picker defaults to (auto)");

    nameIn.value = "phone";
    const markNew = calls.length;
    fire(buttonExact(form, "Create")[0], "click");
    await flush();
    const newCalls = calls.slice(markNew).filter(a => a[1] === "new-client");
    ok(newCalls.length === 1 && newCalls[0][2] === "phone" &&
       newCalls[0].indexOf("--ip") < 0,
       "(auto) sends `new-client phone` with no --ip flag");
    const banner = byClass(container, "wgc-banner-warn")[0];
    ok(!!banner, "reused:true renders the prominent .wgc-banner-warn banner (not a toast)");
    ok(textOf(banner).indexOf("reusing the least recently seen 172.16.0.9") >= 0,
       "the banner carries the backend's warning text");
    ok(textOf(banner).indexOf("REUSED") >= 0 && buttonExact(banner, "Dismiss").length === 1,
       "the banner is explicit and sticky until dismissed");

    /* ============================================================== */
    section("5. client packages: five OS tabs, steps above files, masked key");

    const markPkg = calls.length;
    fire(buttonExact(container, "Package")[0], "click");
    await flush();

    let pkg = byClass(container, "wgc-pkg")[0];
    ok(!!pkg, "the package panel renders under the config row");
    const tabLabels = byClass(pkg, "wgc-tab").map(textOf);
    ok(tabLabels.join("|") === "Windows|Linux|pfSense|OPNsense|FreeBSD",
       "five OS tabs render: Windows / Linux / pfSense / OPNsense / FreeBSD");
    ok(calls.slice(markPkg).some(a => a[1] === "client-package" && a[2] === "laptop" &&
                                      a[3] === "lab" && a[4] === "--os" && a[5] === "windows"),
       "opening the panel calls `client-package laptop lab --os windows`");

    const steps = byClass(pkg, "wgc-pkg-steps")[0];
    ok(!!steps && byTag(steps, "li").length === 3,
       "instructions render as 3 numbered steps");
    ok(textOf(byTag(steps, "li")[0]) === "Install WireGuard for windows.",
       "the generator's own “1.” numbering is stripped from each step");
    const order = flat(pkg);
    const firstFile = byClass(pkg, "wgc-file")[0];
    ok(order.indexOf(steps) >= 0 && order.indexOf(firstFile) >= 0 &&
       order.indexOf(steps) < order.indexOf(firstFile),
       "instructions render ABOVE the files");
    ok(textOf(byClass(pkg, "wgc-undo-note")[0]).indexOf("replays the undo file in reverse") >= 0,
       "undo_note renders as a highlighted callout");

    const files = byClass(pkg, "wgc-file");
    ok(files.length === 2 &&
       textOf(byClass(files[0], "wgc-file-name")[0]) === "laptop-lab.conf" &&
       textOf(byClass(files[0], "wgc-file-mode")[0]) === "mode 0600" &&
       textOf(byClass(files[1], "wgc-file-mode")[0]) === "mode 0755",
       "each bundle file is a titled block with its mode note");
    ok(textOf(pkg).indexOf("SUPERSECRETFIXTUREKEY") < 0 &&
       textOf(byClass(files[0], "wgc-file-body")[0]).indexOf("•") >= 0,
       "the .conf private key is masked until revealed");
    ok(buttonExact(files[0], "Copy").length === 1 &&
       buttonExact(files[0], "Download").length === 1,
       "each file offers copy-to-clipboard and a download");

    fire(buttonExact(files[0], "Reveal private key")[0], "click");
    pkg = byClass(container, "wgc-pkg")[0];
    ok(textOf(pkg).indexOf("SUPERSECRETFIXTUREKEY") >= 0,
       "Reveal shows the key in the .conf block");

    /* download goes through Blob, never a data: URI */
    globalThis.__blobs.length = 0;
    const files2 = byClass(pkg, "wgc-file");
    fire(buttonExact(files2[1], "Download")[0], "click");
    ok(globalThis.__blobs.length === 1 &&
       globalThis.__blobs[0].content.indexOf("echo install for windows") >= 0,
       "Download builds a Blob with the exact file content (no data: URI path)");

    const markLinux = calls.length;
    fire(buttonExact(pkg, "Linux")[0], "click");
    await flush();
    ok(calls.slice(markLinux).some(a => a[1] === "client-package" && a[5] === "linux"),
       "switching tab calls `client-package … --os linux`");
    pkg = byClass(container, "wgc-pkg")[0];
    ok(byClass(pkg, "wgc-file").length === 2 &&
       textOf(pkg).indexOf("Install WireGuard for linux.") >= 0,
       "the Linux bundle renders its own steps and files");

    /* ============================================================== */
    section("6. config viewer QR is a scannable <img> bitmap, not text art");

    /* open the config viewer for laptop/lab, then ask for the QR bitmap */
    fire(buttonExact(container, "Show config")[0], "click");
    await flush();
    const markQr = calls.length;
    fire(buttonExact(container, "Show QR")[0], "click");
    await flush();

    ok(calls.slice(markQr).some(a => a[1] === "get-config" && a[2] === "laptop" &&
                                     a[3] === "lab" && a.indexOf("--qr") >= 0),
       "Show QR fetches the config with `get-config laptop lab --qr`");

    const qrImg = byClass(container, "wgc-qr")[0];
    ok(!!qrImg && qrImg.tag === "img",
       "the QR renders as an <img> bitmap, not a <pre> of text art");
    ok(!!qrImg && qrImg.getAttribute("src") === QR_PNG_DATA_URL,
       "the <img> src is the helper's PNG data URL, verbatim");
    ok(!!qrImg && qrImg.getAttribute("src").indexOf("data:image/png;base64,") === 0,
       "the QR src is a base64 PNG data URL");
    ok(!!qrImg && (qrImg.getAttribute("alt") || "").length > 0,
       "the QR <img> carries descriptive alt text");
    ok(byTag(container, "pre").every(n => !hasClass(n, "wgc-qr")),
       "no <pre class=\"wgc-qr\"> text-art node is left in the tree");

    /* ============================================================== */
    section("7. error attribution: a Cockpit problem code is never wg-admin's");

    const cls = WGClient.compute.classify;
    ok(cls({ problem: "terminated" }).blame === "cockpit",
       "classify: problem code “terminated” blames Cockpit");
    ok(cls({ problem: "access-denied" }).blame === "cockpit",
       "classify: “access-denied” blames Cockpit");
    ok(cls({ problem: "not-found" }).blame === "cockpit",
       "classify: “not-found” (helper missing) is a Cockpit report, not backend output");
    ok(cls({ problem: "", exit_status: 4, message: "boom" }).blame === "backend" &&
       cls({ problem: "", exit_status: 4, message: "boom" }).detail === "boom",
       "classify: empty problem + exit_status blames wg-admin and quotes its stderr");

    globalThis.cockpit = deniedCockpit();
    WGClient = loadWGClient();                 /* fresh closure state */
    const container2 = makeNode("div");
    WGClient.render(container2, { heading: false });
    await flush();

    const gate = byClass(container2, "wg-alert")[0];
    ok(!!gate && textOf(gate).indexOf("Administrative access is required") >= 0,
       "an access-denied load renders the privilege gate panel");
    ok(textOf(gate).indexOf("Source: Cockpit") >= 0,
       "the panel names Cockpit as the source");
    ok(textOf(gate).indexOf("privilege escalation declining, not wg-admin") >= 0 &&
       textOf(gate).indexOf("exited") < 0,
       "the panel explicitly says wg-admin never ran - the code is not backend output");

    /* ============================================================== */
    section("8. hygiene");

    ok(superuserViolations.length === 0,
       "all " + calls.length + " spawns used superuser:\"require\"");
    ok(WGCLIENT_SRC.indexOf("console.") < 0,
       "the shipped file contains no console.* calls at all (secrets can never leak there)");
    ok(WGCLIENT_SRC.indexOf("data:") < 0 || WGCLIENT_SRC.indexOf("createObjectURL") >= 0,
       "downloads use Blob + object URL");

    const fixtureSchema = WGClient.compute.normaliseSchema(JSON.parse(FIXTURE_TEXT));
    ok(fixtureSchema.ok && fixtureSchema.version === 2 &&
       fixtureSchema.groups.length === 2 && fixtureSchema.recommendations.length === 7,
       "the fixture normalises: version 2, 2 groups, 7 recommendations");
    const controls = [];
    fixtureSchema.groups.forEach(g => g.fields.forEach(f => controls.push(f.control)));
    ok(["number", "text", "toggle", "select", "radio", "cidr-set", "readonly",
        "password-reveal"].every(c => controls.indexOf(c) >= 0),
       "the fixture exercises all eight documented control types");

    /* ============================================================== */
    section("9. rapid-delete races: one mutation at a time, coalesced refresh");

    function delay(ms) {
        return new Promise(resolve => {
            GLib.timeout_add(GLib.PRIORITY_DEFAULT, Math.max(1, ms), () => {
                resolve(); return GLib.SOURCE_REMOVE;
            });
        });
    }
    function lcg(seed) {           /* deterministic "random" latencies */
        let x = seed;
        return () => { x = (x * 1103515245 + 12345) % 2147483648; return x / 2147483648; };
    }
    function namesIn(root) {
        return byClass(root, "name").map(n => textOf(n));
    }
    function clientObj(n) {
        return { name: n, ip: "172.16.0.1" + n.length, enabled: true,
                 configs: [{ name: "lab", allowed_ips: ["172.16.0.0/24"] }] };
    }

    /* 9a/9b: ten rapid deletes with random latencies */
    const names = [];
    for (let i = 0; i < 10; i++) names.push("peer" + i);
    const live = new Set(names);
    const rnd = lcg(42);
    let inFlightMut = 0, maxInFlightMut = 0, mutSpawns = 0, listSpawns = 0;
    globalThis.cockpit = {
        spawn(argv, opts) {
            calls.push(argv.slice());
            if (!opts || opts.superuser !== "require") superuserViolations.push(argv.join(" "));
            const verb = argv[1];
            const lat = 2 + Math.floor(rnd() * 25);
            if (verb === "del-client") {
                mutSpawns++; inFlightMut++;
                maxInFlightMut = Math.max(maxInFlightMut, inFlightMut);
                return delay(lat).then(() => {
                    inFlightMut--; live.delete(argv[2]);
                    return JSON.stringify({ ok: true });
                });
            }
            if (verb === "list") {
                listSpawns++;
                const snap = Array.from(live).map(clientObj);   /* snapshot at call time */
                return delay(lat).then(() => JSON.stringify({ clients: snap }));
            }
            const data = fakeReply(argv);
            return delay(lat).then(() => JSON.stringify(data));
        }
    };
    WGClient = loadWGClient();
    const c9 = makeNode("div");
    WGClient.render(c9, { heading: false });
    await delay(300);
    ok(namesIn(c9).filter(n => /^peer/.test(n)).length === 10, "9: ten clients rendered");

    /* open every card (each click repaints, so re-query) */
    for (let i = 0; i < 10; i++) fire(buttonExact(c9, "Manage")[0], "click");
    const listBefore = listSpawns;
    for (let i = 0; i < 10; i++) {
        fire(buttonExact(c9, "Delete client…")[0], "click");
        fire(buttonExact(c9, "Confirm delete client")[0], "click");
    }
    ok(buttonExact(c9, "Queued…").length + buttonExact(c9, "Deleting…").length === 10,
       "9: all ten rows show as queued/deleting straight after the burst");
    await delay(1500);
    ok(mutSpawns === 10, "9: all ten del-client mutations ran (got " + mutSpawns + ")");
    ok(maxInFlightMut === 1,
       "9a: at most 1 wg-admin mutation spawn in flight at a time (max " + maxInFlightMut + ")");
    ok(listSpawns - listBefore <= 2,
       "9b: refreshes coalesce: <=2 list reads for the burst (got " + (listSpawns - listBefore) + ")");
    ok(namesIn(c9).filter(n => /^peer/.test(n)).length === 0,
       "9: no deleted client is left on screen");
    ok(textOf(c9).indexOf("Deleted 10 clients") >= 0,
       "9: one aggregated notice \u201cDeleted 10 clients\u201d, not last-writer-wins");

    /* 9c: a stale list that resolves AFTER a newer one is not applied */
    let listN = 0;
    globalThis.cockpit = {
        spawn(argv, opts) {
            calls.push(argv.slice());
            if (argv[1] === "list") {
                listN++;
                if (listN === 1)          /* slow + stale */
                    return delay(120).then(() => JSON.stringify(
                        { clients: [clientObj("ghost"), clientObj("keeper")] }));
                return delay(5).then(() => JSON.stringify({ clients: [clientObj("keeper")] }));
            }
            return Promise.resolve(JSON.stringify(fakeReply(argv)));
        }
    };
    WGClient = loadWGClient();
    const c9c = makeNode("div");
    WGClient.render(c9c, { heading: false, autoload: false });
    const p1 = WGClient.refresh();
    await delay(10);
    const p2 = WGClient.refresh();       /* newer request while the first is in flight */
    await Promise.all([p1, p2]);
    await delay(300);
    ok(namesIn(c9c).indexOf("ghost") < 0,
       "9c: a stale list resolving after a newer request is not applied (no ghost row)");
    ok(namesIn(c9c).indexOf("keeper") >= 0, "9c: the newer list is shown");

    /* 9d: lock-timeout / transient faults never raise the blocking gate */
    const LOCK = "wg-admin: could not acquire /etc/wireguard/.wg-admin.lock within 15s";
    function faultyCockpit(failList) {
        return {
            spawn(argv) {
                calls.push(argv.slice());
                if (argv[1] === "del-client")
                    return Promise.reject({ problem: "", exit_status: 1, message: LOCK });
                if (argv[1] === "list" && failList)
                    return Promise.reject(failList);
                if (argv[1] === "list")
                    return Promise.resolve(JSON.stringify({ clients: [clientObj("solo")] }));
                return Promise.resolve(JSON.stringify(fakeReply(argv)));
            }
        };
    }
    function gated(root) {
        return textOf(root).indexOf("Administrative access is required") >= 0 ||
               textOf(root).indexOf("Cockpit could not run the helper") >= 0 && namesIn(root).indexOf("solo") < 0;
    }
    globalThis.cockpit = faultyCockpit(null);
    WGClient = loadWGClient();
    const c9d = makeNode("div");
    WGClient.render(c9d, { heading: false });
    await delay(100);
    fire(buttonExact(c9d, "Manage")[0], "click");
    fire(buttonExact(c9d, "Delete client…")[0], "click");
    fire(buttonExact(c9d, "Confirm delete client")[0], "click");
    await delay(100);
    ok(namesIn(c9d).indexOf("solo") >= 0 && !gated(c9d),
       "9d: a wg-admin lock-timeout on del-client does not gate the page");
    ok(textOf(c9d).indexOf("could not acquire") >= 0,
       "9d: the lock-timeout is still reported as a notice");

    globalThis.cockpit = faultyCockpit({ problem: "terminated", message: "" });
    WGClient = loadWGClient();
    const c9e = makeNode("div");
    WGClient.render(c9e, { heading: false });
    await delay(100);
    ok(textOf(c9e).indexOf("Try again") < 0 && textOf(c9e).indexOf("Reading client list") < 0 &&
       byClass(c9e, "wg-alert").length > 0,
       "9d: a transient Cockpit fault (terminated) on list is a notice, not the blocking gate");
    ok(textOf(c9e).indexOf("Retry") >= 0,
       "9d: it renders as the non-blocking per-verb panel (Retry), not the gate (Try again)");

    /* ============================================================== */
    section("10. client bulk select / filter / batch delete + Recently deleted");
    {
        const NOWS = Math.floor(Date.now() / 1000);
        let cl = [];
        ["alice", "bob", "carol", "dave"].forEach((n, i) =>
            cl.push({ name: n, ip: "172.16.0." + (10 + i), enabled: n !== "dave",
                      configs: n === "carol" ? [] : [{ name: "lab", allowed_ips: ["172.16.0.0/24"] }] }));
        let trash = [
            { id: "20261110-peer-AAAA", kind: "peer", name: "", ip: "172.16.0.50/32", iface: "wg0",
              public_key: "PEERKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", deleted_at: NOWS - 86400,
              expires_at: NOWS + 29 * 86400 },
            { id: "20261109-zed", kind: "client", name: "zed", ip: "172.16.0.60", iface: "wg0",
              deleted_at: NOWS - 3 * 86400, expires_at: NOWS + 27 * 86400 }
        ];
        const mutCalls = [];
        globalThis.cockpit = {
            spawn(argv, opts) {
                calls.push(argv.slice());
                const verb = argv[1];
                if (verb === "list") return Promise.resolve(JSON.stringify({ clients: cl }));
                if (verb === "trash-list") return Promise.resolve(JSON.stringify({ retention_days: 30, entries: trash }));
                if (verb === "del-client") {
                    mutCalls.push(argv.slice(1));
                    const gone = argv.slice(2);
                    cl = cl.filter(c => gone.indexOf(c.name) < 0);
                    return Promise.resolve(JSON.stringify({ results: gone.map(n => ({ name: n, ok: true })), deleted: gone.length, failed: 0 }));
                }
                if (verb === "restore" || verb === "trash-purge") {
                    mutCalls.push(argv.slice(1));
                    const ids = argv.slice(2);
                    trash = trash.filter(e => ids.indexOf(e.id) < 0);
                    return Promise.resolve(JSON.stringify({ results: ids.map(i => ({ id: i, ok: verb === "restore" ? i !== "BAD" : true })) }));
                }
                return Promise.resolve(JSON.stringify(fakeReply(argv)));
            }
        };
        WGClient = loadWGClient();
        const c10 = makeNode("div");
        WGClient.render(c10, { heading: false });
        await flush(12);
        const chip = re => all(c10, n => n.tag === "button" && re.test(n.textContent))[0];
        ok(!!chip(/^All \(4\)$/) && !!chip(/^Enabled \(3\)$/) && !!chip(/^Disabled \(1\)$/) && !!chip(/^No configs \(1\)$/),
           "10: state chips carry counts");
        const tb = byClass(c10, "wg-toolbar")[0];
        ok(!!tb && !!buttonExact(tb, "Create client")[0], "10: actions live in a toolbar above the cards");

        fire(chip(/^Enabled/), "click");
        ok(namesIn(c10).filter(n => /^(alice|bob|carol|dave)$/.test(n)).length === 3, "10: Enabled filter shows 3 clients");
        const selAll = all(c10, n => n.tag === "input" && n.attrs["aria-label"] === "Select all shown clients")[0];
        selAll.checked = true; fire(selAll, "change");
        ok(buttonExact(c10, "Delete selected (3)").length === 1, "10: select-all-shown selects only the 3 shown (dave excluded)");

        fire(buttonExact(c10, "Delete selected (3)")[0], "click");
        const box = byClass(c10, "wgc-bulk-confirm")[0];
        ok(!!box && /alice, bob, carol/.test(textOf(box)) && /wg-admin del-client alice bob carol/.test(textOf(box)),
           "10: confirm shows the names and the exact single command");
        ok(/Recently deleted for 30 days/.test(textOf(box)), "10: confirm says the clients go to Recently deleted");
        fire(buttonExact(c10, "Confirm delete 3")[0], "click");
        await flush(20);
        ok(mutCalls.length === 1 && mutCalls[0].join(" ") === "del-client alice bob carol",
           "10: ONE del-client call carries all three names");

        section("10b. Recently deleted panel");
        const det = byClass(c10, "wg-trash")[0];
        ok(!!det && /Recently deleted \(2\)/.test(textOf(det)), "10b: panel lists both entries");
        ok(/in 29 days/.test(textOf(det)) && /in 27 days/.test(textOf(det)), "10b: shows days until expiry");
        const rows = all(det, n => n.tag === "input" && /^Select deleted/.test(n.attrs["aria-label"] || ""));
        rows[0].checked = true; fire(rows[0], "change");
        const det2 = byClass(c10, "wg-trash")[0];
        fire(buttonExact(det2, "Restore selected (1)")[0], "click");
        await flush(20);
        ok(mutCalls[1] && mutCalls[1][0] === "restore" && mutCalls[1].length === 2, "10b: Restore selected -> one restore call");
        ok(/Recently deleted \(1\)/.test(textOf(byClass(c10, "wg-trash")[0])), "10b: restored entry leaves the panel after refresh");
        const rows2 = all(byClass(c10, "wg-trash")[0], n => n.tag === "input" && /^Select deleted/.test(n.attrs["aria-label"] || ""));
        rows2[0].checked = true; fire(rows2[0], "change");
        fire(buttonExact(byClass(c10, "wg-trash")[0], "Delete permanently (1)")[0], "click");
        ok(buttonExact(byClass(c10, "wg-trash")[0], "Confirm delete permanently").length === 1, "10b: permanent delete needs a confirm step");
        fire(buttonExact(byClass(c10, "wg-trash")[0], "Confirm delete permanently")[0], "click");
        await flush(20);
        ok(mutCalls[2] && mutCalls[2][0] === "trash-purge", "10b: confirm -> trash-purge");

        /* compact host panel shows only that interface's peer entries */
        trash = [trash[0] || { id: "p1", kind: "peer", name: "", ip: "172.16.0.50/32", iface: "wg0",
                 public_key: "KEY=", deleted_at: NOWS, expires_at: NOWS + 30 * 86400 },
                 { id: "p2", kind: "peer", name: "", ip: "10.0.0.1/32", iface: "wg1", public_key: "K2=",
                   deleted_at: NOWS, expires_at: NOWS + 30 * 86400 },
                 { id: "c1", kind: "client", name: "cx", ip: "172.16.0.9", iface: "wg0",
                   deleted_at: NOWS, expires_at: NOWS + 30 * 86400 }];
        await WGClient.refresh();
        const compact = WGClient.trashNode({ iface: "wg0", compact: true });
        ok(/Recently deleted \(1\)/.test(textOf(compact)), "10c: host-card panel counts only that interface's peer entries");
    }
}

/* ------------------------------------------------------------------ *
 * Run under a main loop so promise chains and idle sources settle
 * ------------------------------------------------------------------ */

let exitStatus = 0;
const loop = GLib.MainLoop.new(null, false);
main().then(() => {
    print("\n---------------------------------------------");
    ok(leakyOpts.length === 0,
       "every wg-admin spawn used pty:true + err:\"out\" (leaky: " + leakyOpts.length + ")");
    print("TOTAL: " + passes + " passed, " + fails + " failed");
    if (fails) {
        print("Failed assertions:");
        failures.forEach(f => print("  - " + f));
        exitStatus = 1;
    }
    loop.quit();
}, e => {
    logError(e, "harness crashed");
    exitStatus = 2;
    loop.quit();
});
loop.run();
System.exit(exitStatus);
