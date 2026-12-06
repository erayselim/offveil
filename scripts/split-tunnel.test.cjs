const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const ts = require("../offveil-ui/node_modules/typescript");

const splitSource = ts.transpileModule(
  fs.readFileSync(path.join(__dirname, "../offveil-ui/src/split-tunnel.ts"), "utf8"),
  { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } },
).outputText;

const i18nSource = ts.transpileModule(
  fs.readFileSync(path.join(__dirname, "../offveil-ui/src/i18n.ts"), "utf8"),
  { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 } },
).outputText;

function loadSplitTunnel(invokeImpl = async () => null) {
  const exports = {};
  vm.runInNewContext(splitSource, {
    exports,
    Set,
    require: (name) => {
      if (name === "@tauri-apps/api/core") return { invoke: invokeImpl };
      throw new Error(`Unexpected import ${name}`);
    },
  });
  return exports;
}

function loadI18n() {
  const exports = {};
  vm.runInNewContext(i18nSource, { exports });
  return exports;
}

const st = loadSplitTunnel();
const i18n = loadI18n();

test("normalizeAppKey handles Windows case-insensitivity and POSIX case-sensitivity", () => {
  assert.equal(
    st.normalizeAppKey("C:/Program Files/Example/App.exe"),
    st.normalizeAppKey("c:\\Program Files\\example\\app.exe"),
  );
  assert.equal(
    st.normalizeAppKey("\\\\?\\C:\\Tools\\App.exe"),
    "c:\\tools\\app.exe",
  );
  assert.equal(
    st.normalizeAppKey("\\\\?\\UNC\\Server\\Share\\App.exe"),
    "\\\\server\\share\\app.exe",
  );
  assert.equal(
    st.normalizeAppKey("/Applications/Example.app/"),
    "/Applications/Example.app",
  );
  assert.notEqual(
    st.normalizeAppKey("/Applications/Example.app"),
    st.normalizeAppKey("/Applications/example.app"),
  );
});

test("normalizeSplitTunnelConfig sanitizes mode, deduplicates, and caps apps", () => {
  const cfg = st.normalizeSplitTunnelConfig({
    mode: "invalid",
    version: 0,
    apps: [
      { name: "  Tool A  ", path: "C:\\Apps\\Tool\\tool.exe" },
      { name: "Tool A dup", path: "c:/apps/tool/TOOL.EXE" },
      { name: "Empty path", path: "   " },
      { name: "Bundle", path: "/Applications/Browser.app" },
    ],
  });
  assert.equal(cfg.mode, "all");
  assert.equal(cfg.version, 1);
  assert.equal(cfg.apps.length, 2);
  assert.equal(cfg.apps[0].name, "Tool A");
  assert.equal(cfg.apps[1].path, "/Applications/Browser.app");
});

test("hasSplitTunnelApp, mergeSplitTunnelApps, and removeSplitTunnelApp manage lists cleanly", () => {
  const existing = [{ name: "Browser", path: "C:\\Program Files\\Browser\\browser.exe" }];
  assert.equal(st.hasSplitTunnelApp(existing, "c:/program files/browser/BROWSER.EXE"), true);
  assert.equal(st.hasSplitTunnelApp(existing, "C:\\Program Files\\Editor\\editor.exe"), false);

  const merged = st.mergeSplitTunnelApps(
    existing,
    [
      { name: "Browser dup", path: "C:\\Program Files\\Browser\\browser.exe" },
      { name: "Editor", path: "C:\\Program Files\\Editor\\editor.exe" },
      { name: "Player", path: "C:\\Program Files\\Player\\player.exe" },
    ],
    2,
  );
  assert.equal(merged.added, 1);
  assert.equal(merged.truncated, true);
  assert.equal(merged.apps.length, 2);
  assert.equal(merged.apps[1].name, "Editor");

  const removed = st.removeSplitTunnelApp(merged.apps, "c:\\program files\\browser\\browser.exe");
  assert.equal(removed.length, 1);
  assert.equal(removed[0].name, "Editor");
});

test("filterRunningApps matches name or path case-insensitively", () => {
  const apps = [
    { name: "Alpha", path: "C:\\Apps\\Alpha\\alpha.exe" },
    { name: "Beta", path: "/Applications/Beta.app" },
  ];
  assert.equal(st.filterRunningApps(apps, "").length, 2);
  assert.deepEqual(
    st.filterRunningApps(apps, "alp").map((a) => a.name),
    ["Alpha"],
  );
  assert.deepEqual(
    st.filterRunningApps(apps, "/applications/beta").map((a) => a.name),
    ["Beta"],
  );
  assert.equal(st.filterRunningApps(apps, "missing").length, 0);
});

test("shortenAppPath keeps short paths intact and abbreviates long paths", () => {
  assert.equal(st.shortenAppPath("/Applications/Editor.app", 40), "/Applications/Editor.app");

  const winLong = "C:\\Users\\user\\AppData\\Local\\VendorName\\app-1.2.3\\ClientApp.exe";
  const winShort = st.shortenAppPath(winLong, 36);
  assert.ok(winShort.length <= 36, `expected <= 36, got ${winShort.length}: ${winShort}`);
  assert.ok(winShort.startsWith("C:\\…\\"), `unexpected prefix: ${winShort}`);
  assert.ok(winShort.endsWith("ClientApp.exe"), `unexpected tail: ${winShort}`);

  const macLong = "/Users/example/Library/Application Support/Vendor/Subdir/HelperTool.app";
  const macShort = st.shortenAppPath(macLong, 34);
  assert.ok(macShort.length <= 34, `expected <= 34, got ${macShort.length}: ${macShort}`);
  assert.ok(macShort.startsWith("/…/"), `unexpected prefix: ${macShort}`);
  assert.ok(macShort.endsWith("HelperTool.app"), `unexpected tail: ${macShort}`);
});

test("formatSplitTunnelTriggerLabel matches TR and EN summaries", () => {
  const tr = i18n.t("tr");
  const en = i18n.t("en");
  const trLabels = {
    all: tr.splitTunnelSummaryAll,
    inclusive: tr.splitTunnelSummaryInclusive,
    exclusive: tr.splitTunnelSummaryExclusive,
  };
  const enLabels = {
    all: en.splitTunnelSummaryAll,
    inclusive: en.splitTunnelSummaryInclusive,
    exclusive: en.splitTunnelSummaryExclusive,
  };

  assert.equal(st.formatSplitTunnelTriggerLabel({ mode: "all", apps: [] }, trLabels), "Tüm uygulamalar");
  assert.equal(st.formatSplitTunnelTriggerLabel({ mode: "inclusive", apps: [{ name: "A", path: "/a" }] }, trLabels), "Yalnızca seçili · 1");
  assert.equal(st.formatSplitTunnelTriggerLabel({ mode: "exclusive", app_count: 3 }, trLabels), "Hariç tutulanlar · 3");

  assert.equal(st.formatSplitTunnelTriggerLabel({ mode: "all", apps: [] }, enLabels), "All apps");
  assert.equal(st.formatSplitTunnelTriggerLabel({ mode: "inclusive", app_count: 2 }, enLabels), "Only selected · 2");
  assert.equal(st.formatSplitTunnelTriggerLabel({ mode: "exclusive", apps: [] }, enLabels), "Excluded · 0");
});

test("splitTunnelSummaryMatches detects divergence without false positives", () => {
  const cfg = { version: 1, mode: "exclusive", apps: [{ name: "A", path: "/a" }] };
  assert.equal(st.splitTunnelSummaryMatches(cfg, null), true);
  assert.equal(st.splitTunnelSummaryMatches(cfg, { mode: "exclusive", app_count: 1 }), true);
  assert.equal(st.splitTunnelSummaryMatches(cfg, { mode: "exclusive", app_count: 2 }), false);
  assert.equal(st.splitTunnelSummaryMatches(cfg, { mode: "inclusive", app_count: 1 }), false);
});

test("IPC wrappers call exact Tauri command names and normalize responses", async () => {
  const calls = [];
  const mocked = loadSplitTunnel(async (cmd, args) => {
    calls.push({ cmd, args });
    if (cmd === "get_split_tunnel" || cmd === "set_split_tunnel") {
      return {
        version: 1,
        mode: "inclusive",
        apps: [{ id: "1", name: "App", path: "C:\\Apps\\app.exe" }],
      };
    }
    if (cmd === "pick_split_tunnel_apps" || cmd === "list_running_apps") {
      return [{ name: "App", path: "C:\\Apps\\app.exe" }];
    }
    throw new Error(`unexpected cmd: ${cmd}`);
  });

  const got = await mocked.getSplitTunnel();
  assert.equal(got.mode, "inclusive");
  const saved = await mocked.setSplitTunnel({
    version: 1,
    mode: "inclusive",
    apps: [{ name: "App", path: "C:\\Apps\\app.exe" }],
  });
  assert.equal(saved.apps.length, 1);
  const picked = await mocked.pickSplitTunnelApps();
  assert.equal(picked.length, 1);
  const running = await mocked.listRunningApps();
  assert.equal(running.length, 1);

  assert.deepEqual(
    calls.map((c) => c.cmd),
    ["get_split_tunnel", "set_split_tunnel", "pick_split_tunnel_apps", "list_running_apps"],
  );
  assert.equal(calls[1].args.config.mode, "inclusive");
});
