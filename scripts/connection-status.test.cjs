const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const ts = require("../offveil-ui/node_modules/typescript");
const source = ts.transpileModule(
  fs.readFileSync(path.join(__dirname, "../offveil-ui/src/connection-status.ts"), "utf8"),
  { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } },
).outputText;
const exportsForTest = {};
vm.runInNewContext(source, { exports: exportsForTest, Set });
const { isBrokenStatus, isLimitedStatus, isOfflineStatus, isPlainDnsFallback, connectionState, dnsPortHolder, affectedGroups } = exportsForTest;

const selective = (extra = {}) => ({
  state: "active", protection: true, last_error: null,
  network: { mode: "selective", coverage: "dns_web_desync", healthy: true, layers: { dns: "up", tcp: "up", tunnel: "off" } },
  tunnel: { up: true },
  ...extra,
});

test("healthy layers are protected", () => {
  assert.equal(connectionState(selective()), "protected");
  assert.equal(connectionState(selective({ network: { mode: "dns_only", coverage: "dns", healthy: true } })), "protected");
});

test("DNS-only fallback, desync fallback, plaintext DNS fallback and an unreachable group are limited, not broken", () => {
  for (const reason of ["dns_only_fallback", "desync_fallback", "dns_plain_fallback", "group_unreachable"]) {
    const status = selective({ network: { mode: "fallback", coverage: "dns", healthy: false, reason } });
    assert.equal(isLimitedStatus(status), true);
    assert.equal(isBrokenStatus(status), false);
    assert.equal(connectionState(status), "limited");
  }
});

test("only services the user notices are named", () => {
  const groups = [
    { id: "chat", label: "Chat", unreachable: true, impact: "down" },
    { id: "games", unreachable: true, impact: "down" },
    { id: "talk", label: "Talk", unreachable: true, impact: "partial" },
    { id: "unused", label: "Unused", unreachable: true },
    { id: "fine", label: "Fine", healthy: true },
  ];
  const status = selective({ network: { mode: "selective", coverage: "dns_web_desync", healthy: true, groups } });
  assert.deepEqual([...affectedGroups(status, "down")], ["Chat", "games"]);
  assert.deepEqual([...affectedGroups(status, "partial")], ["Talk"]);
  assert.equal(connectionState(status), "protected");
  assert.equal(affectedGroups(selective(), "down").length, 0);
  assert.equal(affectedGroups(null, "down").length, 0);
});

test("the service names are placed in both languages", () => {
  const i18n = fs.readFileSync(path.join(__dirname, "../offveil-ui/src/i18n.ts"), "utf8");
  for (const key of ["groupsDownHint", "groupsPartialHint"]) {
    assert.equal(i18n.match(new RegExp(`^  ${key}: ".*\\{names\\}.*"`, "gm")).length, 2, key);
  }
});

test("a VPN of the user limits protection and is not a fault", () => {
  const status = selective({ tunnel: null, network: { mode: "dns_only", coverage: "dns", healthy: false, reason: "vpn_active", layers: { dns: "up", tcp: "off", tunnel: "off" } } });
  assert.equal(connectionState(status), "limited");
  assert.equal(isBrokenStatus(status), false);
});

test("a VPN that brings its own DNS is limited too", () => {
  const status = selective({ tunnel: null, network: { mode: "dns_only", coverage: "dns", healthy: false, reason: "vpn_dns", layers: { dns: "bypassed", tcp: "off", tunnel: "off" } } });
  assert.equal(connectionState(status), "limited");
  assert.equal(isBrokenStatus(status), false);
});

test("the VPN reasons are explained in both languages", () => {
  const read = (name) => fs.readFileSync(path.join(__dirname, "../offveil-ui/src", name), "utf8");
  assert.match(read("App.tsx"), /case "vpn_active":\s*return m\.vpnHint;/);
  assert.equal(read("i18n.ts").match(/^  vpnHint: "/gm).length, 2);
  assert.match(read("App.tsx"), /case "vpn_dns":\s*return m\.vpnDnsHint;/);
  assert.equal(read("i18n.ts").match(/^  vpnDnsHint: "/gm).length, 2);
});

test("plaintext DNS fallback is surfaced cleanly and clears on recovery or stop", () => {
  const plainReason = selective({
    network: { mode: "selective", coverage: "dns_web_desync", healthy: false, reason: "dns_plain_fallback", layers: { dns: "plain_fallback", tcp: "up", tunnel: "off" } },
    dns: { doh_mode: "plain_skip", transport: "plain", plain_fallbacks: 4 },
  });
  assert.equal(connectionState(plainReason), "limited");
  assert.equal(isPlainDnsFallback(plainReason), true);

  const combined = selective({
    network: { mode: "selective", coverage: "dns_web_tls_fragment", healthy: false, reason: "desync_fallback", layers: { dns: "plain_fallback", tcp: "fallback", tunnel: "off" } },
    dns: { doh_mode: "plain_skip", transport: "plain", plain_fallbacks: 2 },
  });
  assert.equal(connectionState(combined), "limited");
  assert.equal(isPlainDnsFallback(combined), true);

  assert.equal(isPlainDnsFallback(selective({ dns: { doh_mode: "doh", transport: "doh_alt" } })), false);
  assert.equal(isPlainDnsFallback({ state: "stopped", protection: false, dns: { doh_mode: "plain_skip" } }), false);
});

test("a missing internet connection is offline, not broken", () => {
  const status = selective({ network: { mode: "selective", coverage: "dns_web_desync", healthy: false, reason: "offline" } });
  assert.equal(isOfflineStatus(status), true);
  assert.equal(isBrokenStatus(status), false);
  assert.equal(connectionState(status), "offline");
});

test("only a dead resolver or exhausted recovery is broken", () => {
  for (const reason of ["dns_unavailable", "component_unavailable"]) {
    const status = selective({ state: "degraded", last_error: "dns: local resolver stopped", network: { mode: "selective", coverage: "dns", healthy: false, reason } });
    assert.equal(isBrokenStatus(status), true);
    assert.equal(connectionState(status), "broken");
  }
});

test("component recovery in progress reads as reconnecting", () => {
  const status = selective({ transition: "transport_recovery", network: { mode: "selective", coverage: "dns_web_desync", healthy: false, reason: "recovering" } });
  assert.equal(connectionState(status), "reconnecting");
});

test("a group switch keeps a limited path visibly limited", () => {
  const limited = selective({ network: { mode: "selective", coverage: "dns_web_desync", healthy: false, reason: "group_unreachable" } });
  assert.equal(connectionState({ ...limited, transition: "transport_recovery" }), "limited");
  assert.equal(connectionState({ ...limited, transition: "transport_recovery", tunnel: { up: false } }), "reconnecting");
});

test("a path search is visible, keeps protection on and ends with its transition", () => {
  const search = { transition: "path_search" };
  const limited = { network: { mode: "selective", coverage: "dns_web_desync", healthy: false, reason: "group_unreachable" } };
  assert.equal(connectionState(selective(search)), "searching");
  assert.equal(connectionState(selective({ ...limited, ...search })), "searching");
  assert.equal(connectionState(selective(limited)), "limited");
  assert.equal(connectionState(selective()), "protected");
  assert.equal(connectionState(selective({ ...search, network: { ...limited.network, reason: "offline" } })), "offline");
  assert.equal(connectionState(selective({ ...search, state: "degraded", last_error: "x" })), "broken");
  assert.equal(connectionState({ state: "stopped", protection: false, ...search }), "off");
});

test("stopped protection ignores retained errors", () => {
  assert.equal(isBrokenStatus({ protection: false, state: "stopped", last_error: "old error", tunnel: { retry_hint: true } }), false);
  assert.equal(connectionState({ state: "stopped", protection: false }), "off");
});

test("legacy cores keep their meaning", () => {
  assert.equal(isBrokenStatus({ protection: true, state: "active", tunnel: { retry_hint: true } }), true);
  const local = {
    state: "degraded", protection: true, last_error: null,
    network: { mode: "local", coverage: "tls_http_only", healthy: true, reason: "remote_transport_unavailable" },
    tunnel: { up: true, retry_hint: true },
  };
  assert.equal(connectionState(local), "limited");
  assert.equal(connectionState({ ...local, network: { ...local.network, reason: "control_quorum_failed" }, last_error: "x" }), "broken");
});

test("automatic heal never maps its stopped/startup gap to protection off", () => {
  for (const state of ["stopping", "stopped", "starting", "active"]) {
    assert.equal(connectionState({ state, protection: state === "active", transition: "network_heal" }), "reconnecting");
  }
  assert.equal(connectionState({ state: "starting", protection: false }), "connecting");
});

test("a taken DNS port names its program and nothing else does", () => {
  assert.equal(dnsPortHolder("dns: port 53 is in use by my resolver.exe"), "my resolver.exe");
  assert.equal(dnsPortHolder("dns_port_busy: dns: port 53 is in use by resolver.exe"), "resolver.exe");
  assert.equal(connectionState({ state: "stopped", protection: false, last_error: "dns: port 53 is in use by resolver.exe" }), "off");
  for (const other of [null, undefined, "", "tun failed"]) assert.equal(dnsPortHolder(other), null);
});

// The home screen takes the reason from the status, not from the thrown error.
// Waiting for the next poll would show plain "not protected" for seconds, and
// every further click would start that wait again.
test("a failed start shows its reason as soon as the button is free", async () => {
  const app = fs.readFileSync(path.join(__dirname, "../offveil-ui/src/App.tsx"), "utf8");
  const from = app.indexOf("async function onToggle()");
  const code = ts.transpileModule(app.slice(from, app.indexOf("async function onRefresh()", from)), {
    compilerOptions: { target: ts.ScriptTarget.ES2020 },
  }).outputText;
  let status = { state: "stopped", protection: false };
  let shownWhenFree = null;
  const noop = () => {};
  const context = {
    Date, Error, busy: false, status, statusEpochRef: { current: 0 }, statusErrorRef: { current: false },
    setBusyKind: noop, setError: noop, setPhase: noop, setBootstrap: noop, fail: noop, applyStatus: noop,
    refreshSplitTunnel: noop, requiresAdminSetup: () => false, isNeedsInstallError: () => false,
    holdBusy: async () => {},
    setBusy: (on) => { if (!on) shownWhenFree = dnsPortHolder(status.last_error); },
    refreshStatus: async () => { status = { ...status, last_error: "dns: port 53 is in use by other.exe" }; },
    invoke: async (name) => {
      if (name === "set_protection") throw new Error("dns_port_busy");
      return {};
    },
  };
  vm.runInNewContext(`${code}; globalThis.run = onToggle;`, context);
  await context.run();
  assert.equal(shownWhenFree, "other.exe");
});
