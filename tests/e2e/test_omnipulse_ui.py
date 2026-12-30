"""Playwright E2E regression tests for OmniPulse Master Web UI (Desktop + Mobile)."""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_JS_ROOT = REPO_ROOT / "internal" / "master" / "web" / "js"
E2E_PASSWORD = "e2e-test-password-2026"
CLASSIC_SCRIPTS = {"preboot.js", "embed-drive-bridge.js"}


def _find_go_bin() -> str:
    candidate = Path("/config/.local/go/bin/go")
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which("go")
    assert found, "Go toolchain not found in PATH or /config/.local/go/bin/go"
    return found


def _find_chromium_executable() -> str | None:
    for p in ("/usr/bin/chromium", "/usr/bin/chromium-browser"):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_healthz(base_url: str, proc: subprocess.Popen, timeout_sec: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_sec
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
            raise RuntimeError(f"omnipulse master exited early (code={proc.returncode}):\n{out}")
        try:
            with opener.open(f"{base_url}/healthz", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.1)
    raise RuntimeError(f"omnipulse master did not become ready at {base_url}/healthz: {last_err}")


@pytest.fixture(scope="module")
def omnipulse_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    env_bin = os.environ.get("OMNIPULSE_E2E_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)

    build_dir = tmp_path_factory.mktemp("omnipulse_bin")
    bin_path = build_dir / "omnipulse"
    go_bin = _find_go_bin()
    env = os.environ.copy()
    env["GOMAXPROCS"] = "2"
    subprocess.run(
        [go_bin, "build", "-o", str(bin_path), "./cmd/omnipulse"],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )
    assert bin_path.is_file()
    return bin_path


@pytest.fixture(scope="module")
def master_server(omnipulse_binary: Path, tmp_path_factory: pytest.TempPathFactory):
    run_dir = tmp_path_factory.mktemp("omnipulse_master")
    dist_dir = run_dir / "dist"
    dist_dir.mkdir()
    port = _pick_free_port()
    base_url = f"http://127.0.0.1:{port}"

    cfg_path = run_dir / "master.yaml"
    cfg_path.write_text(
        f"""listen: "127.0.0.1:{port}"
public_url: "{base_url}"
releases_dir: "{dist_dir}"
tenant_id: "default"
database_path: "{run_dir / 'master.db'}"
tls:
  enabled: false
  auto_self_signed: false
web:
  enabled: true
  username: "admin"
  default_theme: "amber"
  default_mode: "dark"
auth:
  agent_secret: "{'a' * 64}"
  web_token: "{E2E_PASSWORD}"
  max_clock_skew_sec: 60
telegram:
  enabled: false
""",
        encoding="utf-8",
    )

    # Isolate subprocess from external network: force any optional remote check (e.g. GitHub OTA)
    # to fail fast on closed loopback port 1 while keeping 127.0.0.1 direct.
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(run_dir),
        "TMPDIR": str(run_dir),
        "GOMAXPROCS": "2",
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    proc = subprocess.Popen(
        [str(omnipulse_binary), "master", "--config", str(cfg_path)],
        cwd=str(run_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_healthz(base_url, proc)
        yield {"base_url": base_url, "port": port, "run_dir": run_dir}
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        launch_kwargs: dict = {
            "headless": True,
            "args": ["--no-sandbox", "--no-proxy-server"],
        }
        exe = _find_chromium_executable()
        if exe:
            launch_kwargs["executable_path"] = exe
        br = p.chromium.launch(**launch_kwargs)
        try:
            yield br
        finally:
            br.close()


def _attach_watchers(page, base_url: str):
    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_assets: list[str] = []
    external_requests: list[str] = []

    def on_console(msg):
        if msg.type == "error":
            console_errors.append(msg.text)

    def on_pageerror(err):
        page_errors.append(str(err))

    def on_request(req):
        url = req.url
        if url.startswith(("http://", "https://", "ws://", "wss://")) and not url.startswith(
            (base_url, base_url.replace("http://", "ws://"))
        ):
            external_requests.append(url)

    def on_response(resp):
        url = resp.url
        if url.startswith(base_url):
            path = url[len(base_url) :].split("?", 1)[0]
            if path.startswith(("/js/", "/css/")) and resp.status >= 400:
                failed_assets.append(f"{resp.status} {path}")

    page.on("console", on_console)
    page.on("pageerror", on_pageerror)
    page.on("request", on_request)
    page.on("response", on_response)
    return {
        "console_errors": console_errors,
        "page_errors": page_errors,
        "failed_assets": failed_assets,
        "external_requests": external_requests,
    }


def _assert_clean_watchers(watchers: dict, context_label: str) -> None:
    assert not watchers["page_errors"], f"[{context_label}] pageerror(s): {watchers['page_errors']}"
    assert not watchers["failed_assets"], f"[{context_label}] failed static assets: {watchers['failed_assets']}"
    assert not watchers["console_errors"], f"[{context_label}] console.error(s): {watchers['console_errors']}"
    assert not watchers["external_requests"], f"[{context_label}] external requests leaked: {watchers['external_requests']}"


def _login_ui(page, base_url: str) -> None:
    page.goto(base_url + "/", wait_until="domcontentloaded")
    page.wait_for_selector("#loginModal", state="visible", timeout=15000)
    page.fill("#loginUser", "admin")
    page.fill("#loginPass", E2E_PASSWORD)
    page.click("#btnLoginSubmit")
    page.wait_for_selector("#loginModal", state="hidden", timeout=15000)
    page.wait_for_selector("#paneDynamic .page-title", timeout=15000)


def test_all_frontend_js_modules_parse_and_import_cleanly(browser, master_server):
    """Verify every ES module (including nested views/firewall/*.js) & classic script parses cleanly in V8."""
    base_url = master_server["base_url"]
    ctx = browser.new_context(viewport={"width": 1280, "height": 800})
    page = ctx.new_page()
    watchers = _attach_watchers(page, base_url)
    try:
        page.goto(base_url + "/", wait_until="domcontentloaded")
        page.wait_for_selector("#loginModal:not(.hidden)", timeout=15000)

        all_js = sorted(p.relative_to(WEB_JS_ROOT).as_posix() for p in WEB_JS_ROOT.rglob("*.js"))
        assert "views/firewall.js" in all_js
        assert "views/firewall/state.js" in all_js
        assert "views/firewall/overview.js" in all_js
        assert "views/firewall/whitelist.js" in all_js
        assert "views/firewall/blacklist.js" in all_js
        assert "views/firewall/blacklist_archive.js" in all_js
        assert "views/firewall/blacklist_events.js" in all_js
        assert "views/firewall/node_detail.js" in all_js
        assert "drive-shelf.js" in all_js
        assert "drive-shelf/state.js" in all_js
        assert "drive-shelf/jobs.js" in all_js
        assert "drive-shelf/sync.js" in all_js
        assert "drive-shelf/transfer-modal.js" in all_js
        assert "drive-shelf/drag-bridge.js" in all_js
        assert "drive-shelf/dock-render.js" in all_js
        assert "drive-shelf/dock-events.js" in all_js

        esm_paths = ["/js/" + rel for rel in all_js if Path(rel).name not in CLASSIC_SCRIPTS]
        classic_paths = ["/js/" + rel for rel in all_js if Path(rel).name in CLASSIC_SCRIPTS]

        # 1. Dynamically import every ES module in Chromium V8 (validates strict ESM syntax & import resolution)
        esm_results = page.evaluate(
            """async (paths) => {
                const failures = [];
                for (const p of paths) {
                    try {
                        await import(p);
                    } catch (err) {
                        failures.push({ path: p, error: String(err && err.stack ? err.stack : err) });
                    }
                }
                return failures;
            }""",
            esm_paths,
        )
        assert not esm_results, f"ESM module load failures: {esm_results}"

        # 2. Verify classic (non-module) scripts serve HTTP 200 and parse cleanly in V8 (using about:blank to respect live page's strict no-eval CSP)
        blank_page = ctx.new_page()
        try:
            blank_page.goto("about:blank")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            classic_failures = []
            for p in classic_paths:
                with opener.open(base_url + p, timeout=5.0) as resp:
                    assert resp.status == 200, f"{p} returned HTTP {resp.status}"
                    code = resp.read().decode("utf-8")
                err = blank_page.evaluate(
                    """(src) => {
                        try { new Function(src); return null; } catch (e) { return String(e); }
                    }""",
                    code,
                )
                if err:
                    classic_failures.append({"path": p, "error": err})
            assert not classic_failures, f"Classic script parse failures: {classic_failures}"
        finally:
            blank_page.close()

        # 3. Verify modularized firewall.js & drive-shelf.js expose exact expected public APIs
        fw_exports = page.evaluate(
            """async () => {
                const mod = await import('/js/views/firewall.js?v=108');
                return Object.keys(mod).sort();
            }"""
        )
        assert fw_exports == ["openFirewallNodeDetail", "openFirewallSubView", "renderFirewallView"]

        shelf_exports = page.evaluate(
            """async () => {
                const mod = await import('/js/drive-shelf.js?v=113');
                return Object.keys(mod).sort();
            }"""
        )
        assert shelf_exports == [
            "clearActiveDriveContext",
            "clearSSHDriveContext",
            "closeTransferCenterModal",
            "getActiveTransferCount",
            "initDriveShelf",
            "openTransferCenterModal",
            "registerDriveDockHooks",
            "setDriveShelfVisible",
            "setSSHDriveContext",
            "updateDriveDockMounts",
        ]
        _assert_clean_watchers(watchers, "esm-module-check")
    finally:
        ctx.close()


def test_desktop_login_spa_routes_firewall_modules_and_theme(browser, master_server):
    """Desktop (1440x900): login -> traverse all SPA routes & firewall subviews -> theme & dark/light toggle."""
    base_url = master_server["base_url"]
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    watchers = _attach_watchers(page, base_url)
    try:
        _login_ui(page, base_url)

        # Sidebar SPA navigation checks across primary views
        dynamic_views = [
            ("nodes", "节点"),
            ("processes", "进程管理"),
            ("docker", "容器管理"),
            ("sites", "网站托管"),
            ("mesh", "私有组网"),
            ("firewall", "防火墙联防"),
            ("proxy", "代理协议"),
            ("alerts", "告警规则"),
            ("settings", "系统设置"),
        ]
        for view, expected_heading in dynamic_views:
            page.click(f'#sideNav a.nav-btn[data-view="{view}"]')
            page.wait_for_function(
                """([expectedView, expectedTitle]) => {
                    const active = document.querySelector(`#sideNav a.nav-btn[data-view="${expectedView}"].active`);
                    const pane = document.getElementById('paneDynamic');
                    if (!active || !pane || pane.classList.contains('hidden')) return false;
                    if (pane.querySelector('[data-view-skeleton="1"]')) return false;
                    return pane.innerText.includes(expectedTitle);
                }""",
                arg=[view, expected_heading],
                timeout=15000,
            )

        # Exercise integrated site & proxy availability monitor sub-views + hover popovers
        for route, card_sel, monitor_heading in [
            ("/sites", "#sitesAllHealthCard", "全网站点可用性监控"),
            ("/proxy", "#proxyAllHealthCard", "全网代理可用性监控"),
        ]:
            page.goto(base_url + route, wait_until="domcontentloaded")
            page.wait_for_selector(card_sel, state="visible", timeout=15000)
            page.hover(card_sel)
            page.wait_for_selector(".health-popover", state="visible", timeout=5000)
            page.click(card_sel)
            page.wait_for_function(
                """(txt) => {
                    const pane = document.getElementById('paneDynamic');
                    return !!(pane && !pane.classList.contains('hidden') && pane.innerText.includes(txt));
                }""",
                arg=monitor_heading,
                timeout=15000,
            )

        # Exercise modularized Firewall sub-views via History API routes!
        firewall_subroutes = [
            ("/firewall/whitelist", "全局白名单"),
            ("/firewall/blacklist", "黑名单"),
            ("/firewall/policy", "联防"),
            ("/firewall", "防火墙联防"),
        ]
        for route, expected_text in firewall_subroutes:
            page.goto(base_url + route, wait_until="domcontentloaded")
            page.wait_for_selector("#loginModal", state="hidden", timeout=15000)
            page.wait_for_function(
                """(txt) => {
                    const pane = document.getElementById('paneDynamic');
                    if (!pane || pane.classList.contains('hidden')) return false;
                    if (pane.querySelector('[data-view-skeleton="1"]')) return false;
                    return pane.innerText.includes(txt);
                }""",
                arg=expected_text,
                timeout=15000,
            )

        # Switch Blacklist sub-tabs (Archive + Events) to exercise blacklist_archive.js & blacklist_events.js
        page.goto(base_url + "/firewall/blacklist", wait_until="domcontentloaded")
        page.wait_for_selector("#tabBLArchive", timeout=15000)
        page.click("#tabBLArchive")
        page.wait_for_selector("#tabBLArchive.active", timeout=10000)
        page.click("#tabBLEvents")
        page.wait_for_selector("#tabBLEvents.active", timeout=10000)

        # Navigate to Settings -> Security & Backups sub-routes (plus legacy /backups redirect)
        for route, expected_text in [
            ("/settings/security", "安全"),
            ("/settings/backups", "定时备份计划"),
            ("/backups", "定时备份计划"),
        ]:
            page.goto(base_url + route, wait_until="domcontentloaded")
            page.wait_for_function(
                """(txt) => {
                    const pane = document.getElementById('paneDynamic');
                    return pane && !pane.classList.contains('hidden') && !pane.querySelector('[data-view-skeleton="1"]') && pane.innerText.includes(txt);
                }""",
                arg=expected_text,
                timeout=15000,
            )

        # Navigate to Drive pane (embed-pane)
        page.click('#sideNav a.nav-btn[data-view="drive"]')
        page.wait_for_function(
            """() => {
                const pane = document.getElementById('paneDrive');
                return pane && !pane.classList.contains('hidden') && pane.innerHTML.trim().length > 0;
            }""",
            timeout=15000,
        )

        # Theme palette switch + dark/light mode toggle sync
        page.click('#quickSwatches button[data-theme-pick="cobalt"]')
        assert page.evaluate("() => document.documentElement.dataset.theme") == "cobalt"
        page.click('#quickSwatches button[data-theme-pick="emerald"]')
        assert page.evaluate("() => document.documentElement.dataset.theme") == "emerald"

        before_mode = page.evaluate("() => document.documentElement.dataset.mode")
        page.click("#btnQuickMode")
        after_mode = page.evaluate("() => document.documentElement.dataset.mode")
        assert after_mode != before_mode, f"Expected mode to change from {before_mode}"
        resolved_mode = page.evaluate("() => document.documentElement.dataset.resolvedMode")
        assert resolved_mode in ("dark", "light")

        _assert_clean_watchers(watchers, "desktop-e2e")
    finally:
        ctx.close()


def test_mobile_login_drawer_navigation_and_responsive_layout(browser, master_server):
    """Mobile (390x844): login -> mobile menu drawer -> routes -> dark/light toggle -> no severe overflow."""
    base_url = master_server["base_url"]
    ctx = browser.new_context(
        viewport={"width": 390, "height": 844},
        is_mobile=True,
        has_touch=True,
    )
    page = ctx.new_page()
    watchers = _attach_watchers(page, base_url)
    try:
        _login_ui(page, base_url)

        assert page.is_visible(".mobile-bar")

        for view, expected_heading in [
            ("firewall", "防火墙联防"),
            ("mesh", "私有组网"),
            ("sites", "网站托管"),
            ("settings", "系统设置"),
            ("nodes", "节点"),
        ]:
            page.click("#btnMobileMenu")
            page.wait_for_selector("#sidebar.open", timeout=10000)
            page.click(f'#sideNav a.nav-btn[data-view="{view}"]')
            page.wait_for_function(
                """(txt) => {
                    const pane = document.getElementById('paneDynamic');
                    if (!pane || pane.classList.contains('hidden')) return false;
                    if (pane.querySelector('[data-view-skeleton="1"]')) return false;
                    return pane.innerText.includes(txt);
                }""",
                arg=expected_heading,
                timeout=15000,
            )
            # Ensure no severe horizontal overflow on mobile viewport
            overflow = page.evaluate(
                "() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth })"
            )
            assert overflow["sw"] <= overflow["iw"] + 16, (
                f"Mobile horizontal overflow on view={view}: scrollWidth={overflow['sw']} > innerWidth={overflow['iw']}"
            )

        # Mobile SSH workbench: toolbar must sit below .mobile-bar with visible server drawer & AI buttons
        page.click("#btnMobileMenu")
        page.wait_for_selector("#sidebar.open", timeout=10000)
        page.click('#sideNav a.nav-btn[data-view="terminal"]')
        page.wait_for_selector("#paneTerminal .op-ssh-wb #app.android-app .tabbar.mobile-toolbar", timeout=15000)
        layout = page.evaluate(
            """() => {
                const mb = document.querySelector('.mobile-bar')?.getBoundingClientRect();
                const tb = document.querySelector('#paneTerminal .tabbar.mobile-toolbar')?.getBoundingClientRect();
                const tabsEl = document.querySelector('#paneTerminal .tabbar.mobile-toolbar .tabs')?.getBoundingClientRect();
                const srvBtn = document.querySelector('#paneTerminal .mob-wb-servers')?.getBoundingClientRect();
                return {
                    mbBottom: mb ? mb.bottom : 0,
                    tbTop: tb ? tb.top : -1,
                    tbHeight: tb ? tb.height : 0,
                    tabsHeight: tabsEl ? tabsEl.height : 999,
                    srvWidth: srvBtn ? srvBtn.width : 0,
                    srvHeight: srvBtn ? srvBtn.height : 0,
                };
            }"""
        )
        assert layout["tbHeight"] >= 40, f"Mobile SSH tabbar too small: {layout}"
        assert layout["tabsHeight"] <= 42, f"Mobile SSH tabs wrapped onto multiple rows: {layout}"
        assert layout["tbTop"] >= layout["mbBottom"] - 1, (
            f"Mobile SSH tabbar overlapped by .mobile-bar: {layout}"
        )
        assert layout["srvWidth"] >= 48 and layout["srvHeight"] >= 30, (
            f"Mobile SSH server toggle button not tappable: {layout}"
        )
        page.click("#paneTerminal .mob-wb-servers")
        page.wait_for_selector("#paneTerminal #app.android-app.mobile-sidebar-open #sidebar-panel", timeout=10000)
        page.click("#paneTerminal #sidebar-panel .mob-wb-close")
        page.wait_for_function(
            "() => !document.querySelector('#paneTerminal #app.android-app')?.classList.contains('mobile-sidebar-open')",
            timeout=10000,
        )

        # Mobile dark/light mode toggle button works
        mode_before = page.evaluate("() => document.documentElement.dataset.mode")
        page.click("#btnMobileMode")
        mode_after = page.evaluate("() => document.documentElement.dataset.mode")
        assert mode_after != mode_before

        _assert_clean_watchers(watchers, "mobile-e2e")
    finally:
        ctx.close()


def test_interactive_ui_mutations_nodes_firewall_and_settings(browser, master_server):
    """Interactive UI mutation round-trips: Nodes modal, Firewall policy/WL/BL persistence across reload, Settings controls."""
    base_url = master_server["base_url"]
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    watchers = _attach_watchers(page, base_url)
    try:
        _login_ui(page, base_url)

        # 1. Nodes view: open "添加机器" modal, interact with form fields & dependency toggles, close cleanly
        page.click('#sideNav a.nav-btn[data-view="nodes"]')
        page.wait_for_selector("#btnAddMachine", timeout=15000)
        page.click("#btnAddMachine")
        page.wait_for_selector("#modalRoot:not(.hidden) #pAlias", timeout=10000)

        page.fill("#pAlias", "E2E测试节点")
        page.fill("#pNodeID", "e2e-edge-01")
        assert page.input_value("#pAlias") == "E2E测试节点"
        assert page.input_value("#pNodeID") == "e2e-edge-01"

        # Protected lock disables Mesh & Firewall checkboxes
        page.check("#cLock")
        assert page.is_disabled("#cMesh")
        assert page.is_disabled("#cFW")
        page.uncheck("#cLock")
        assert not page.is_disabled("#cMesh")
        assert not page.is_disabled("#cFW")

        # Unchecking IP Care disables region selector
        page.uncheck("#cIPCare")
        assert page.is_disabled("#pRegion")
        page.check("#cIPCare")
        assert not page.is_disabled("#pRegion")

        page.click("#mCancel")
        page.wait_for_selector("#modalRoot.hidden", state="attached", timeout=10000)

        # 2. Firewall Policy: switch preset -> save -> reload -> verify persistence -> restore standard
        page.goto(base_url + "/firewall/policy", wait_until="domcontentloaded")
        page.wait_for_selector("#btnSaveBanPolicyTop", timeout=15000)
        page.click('button[data-preset="strict"]')
        assert page.input_value("#bpPSWin") == "600"
        page.click("#btnSaveBanPolicyTop")
        page.wait_for_function(
            """() => {
                const b = document.getElementById('bpPresetBadge');
                const dirty = document.getElementById('bpDirtyBadge');
                return b && b.innerText.includes('零容忍') && dirty && dirty.classList.contains('hidden');
            }""",
            timeout=15000,
        )

        page.reload(wait_until="domcontentloaded")
        page.wait_for_selector("#bpPSWin", timeout=15000)
        assert page.input_value("#bpPSWin") == "600"
        assert "bp-preset-active" in (page.get_attribute('button[data-preset="strict"]', "class") or "")

        # Restore to standard preset cleanly
        page.click('button[data-preset="standard"]')
        page.click("#btnSaveBanPolicyTop")
        page.wait_for_function(
            """() => {
                const b = document.getElementById('bpPresetBadge');
                return b && b.innerText.includes('标准');
            }""",
            timeout=15000,
        )

        # 3. Firewall Whitelist: add IP -> reload -> verify persists -> delete -> reload -> verify removed
        wl_ip = "1.2.3.4"
        wl_remark = "E2E白名单往返测试"
        page.goto(base_url + "/firewall/whitelist", wait_until="domcontentloaded")
        page.wait_for_selector("#btnAddGlobalWL", timeout=15000)
        page.click("#btnAddGlobalWL")
        page.wait_for_selector("#wlCIDR", timeout=10000)
        page.fill("#wlCIDR", wl_ip)
        page.fill("#wlRemark", wl_remark)
        page.click("#wSave")
        page.wait_for_function(
            """(ip) => {
                const w = document.getElementById('wlTableWrap');
                return w && w.innerText.includes(ip);
            }""",
            arg=wl_ip,
            timeout=15000,
        )

        page.reload(wait_until="domcontentloaded")
        page.wait_for_function(
            """([ip, remark]) => {
                const w = document.getElementById('wlTableWrap');
                return w && w.innerText.includes(ip) && w.innerText.includes(remark);
            }""",
            arg=[wl_ip, wl_remark],
            timeout=15000,
        )

        # Delete the whitelist entry and confirm removal persists across reload
        page.locator("#wlTableWrap tr", has_text=wl_ip).locator(".wl-del").click()
        page.wait_for_function(
            """(ip) => {
                const w = document.getElementById('wlTableWrap');
                return w && !w.innerText.includes(ip);
            }""",
            arg=wl_ip,
            timeout=15000,
        )
        page.reload(wait_until="domcontentloaded")
        page.wait_for_selector("#wlTableWrap", timeout=15000)
        assert wl_ip not in page.inner_text("#wlTableWrap")

        # 4. Firewall Blacklist: add manual IP -> switch to Manual group -> reload -> verify persists -> delete -> verify removed
        bl_ip = "45.33.32.156"
        page.goto(base_url + "/firewall/blacklist", wait_until="domcontentloaded")
        page.wait_for_selector("#btnAddBLPage", timeout=15000)
        page.click("#btnAddBLPage")
        page.wait_for_selector("#blCIDR", timeout=10000)
        page.fill("#blCIDR", bl_ip)
        page.fill("#blTTL", "24")
        page.fill("#blReason", "manual")
        page.click("#bSave")
        page.wait_for_selector("#modalRoot.hidden", state="attached", timeout=10000)

        page.click('button[data-bl-group="manual"]')
        page.wait_for_selector(f'[data-cidr="{bl_ip}"]', timeout=15000)

        page.reload(wait_until="domcontentloaded")
        page.wait_for_selector('button[data-bl-group="manual"]', timeout=15000)
        page.click('button[data-bl-group="manual"]')
        page.wait_for_selector(f'[data-cidr="{bl_ip}"]', timeout=15000)

        page.locator(f'[data-cidr="{bl_ip}"] .bl-del').click()
        page.wait_for_function(
            """(ip) => !document.querySelector(`[data-cidr="${ip}"]`)""",
            arg=bl_ip,
            timeout=15000,
        )
        page.reload(wait_until="domcontentloaded")
        page.wait_for_selector('button[data-bl-group="manual"]', timeout=15000)
        page.click('button[data-bl-group="manual"]')
        page.wait_for_selector("#blWorkHost", timeout=15000)
        assert page.locator(f'[data-cidr="{bl_ip}"]').count() == 0

        # 5. Settings view: exercise transport priority save + cancel, and traverse all 4 tabs with 0 errors
        page.goto(base_url + "/settings", wait_until="domcontentloaded")
        page.wait_for_selector("#tpBtnRow", timeout=15000)

        page.click('button[data-preview-transport="smart"]')
        assert not page.is_disabled("#btnSaveTransport")
        page.click("#btnSaveTransport")
        page.wait_for_function(
            """() => {
                const badge = document.getElementById('tpActiveBadge');
                return badge && badge.innerText.includes('智能自动');
            }""",
            timeout=15000,
        )

        page.reload(wait_until="domcontentloaded")
        page.wait_for_function(
            """() => {
                const badge = document.getElementById('tpActiveBadge');
                return badge && badge.innerText.includes('智能自动');
            }""",
            timeout=15000,
        )

        # Preview another mode and test cancel restores clean state
        page.click('button[data-preview-transport="mesh_first"]')
        page.wait_for_selector("#btnCancelTransport", state="visible", timeout=5000)
        page.click("#btnCancelTransport")
        assert page.is_disabled("#btnSaveTransport")

        # Traverse all Settings sub-tabs cleanly
        for tab_id, expected_marker in [
            ("account", "2FA"),
            ("access", "公网"),
            ("security", "防护"),
            ("theme", "外观"),
        ]:
            page.click(f'button[data-set-tab="{tab_id}"]')
            page.wait_for_function(
                """([tid, txt]) => {
                    const btn = document.querySelector(`button[data-set-tab="${tid}"].active`);
                    const body = document.getElementById('settingsTabBody');
                    return !!(btn && body && body.innerText.includes(txt));
                }""",
                arg=[tab_id, expected_marker],
                timeout=15000,
            )

        _assert_clean_watchers(watchers, "interactive-mutations-e2e")
    finally:
        ctx.close()
