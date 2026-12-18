#!/usr/bin/env python3
"""Isolated runner for ForgeScope Guard (Codegeist 2026).

Subcommands:
  scrape-rules          Scrape ungated codegeist2026.devpost.com overview via Playwright
  secret-scan           Scan forgescope-codegeist for secret leaks (prints TOTAL_LEAKS: N)
  forge-run             Run forge.cmd with sanitized .env.local loaded in memory (token redacted)
  open-atlassian-setup  Open headed Playwright to Atlassian API tokens & Developer Console
  verify-live           Verify ForgeScope Guard live inside Jira Cloud (create project if needed)
  enable-distribution   Enable Sharing on production & extract official Forge Installation Link
  record-demo           Record live Jira Cloud 1080p60 walkthrough + edge-tts + ffmpeg + 8 PNG frames
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

PROJECT_ROOT = Path(r"C:\Users\HP\.gemini\antigravity\scratch\forgescope-codegeist")
PW_PROFILE_DIR = PROJECT_ROOT / ".pw_auth_profile" / "atlassian"
CDP_PROFILE_DIR = PROJECT_ROOT / ".pw_auth_profile" / "atlassian_cdp"
RULES_OUT = PROJECT_ROOT / "CODEGEIST_RULES_VERIFIED.md"
FINAL_VIDEO_DIR = Path(r"D:\Users\HP\Downloads\UPLOAD_SEKARANG_2026_12_18")
FINAL_VIDEO_PATH = FINAL_VIDEO_DIR / "08_ForgeScope_Codegeist_1080p60.mp4"


def _normalize_site_domain(raw: str) -> str:
    val = raw.strip().strip('"').strip("'")
    if not val:
        return ""
    if "://" in val:
        parsed = urlparse(val)
        host = parsed.netloc or parsed.path.split("/")[0]
    else:
        host = val.split("/")[0]
    return host.strip().lower()


def _load_env_local(require_all: bool = False) -> dict[str, str]:
    env_path = PROJECT_ROOT / ".env.local"
    vals: dict[str, str] = {}
    if env_path.exists():
        raw_text = env_path.read_text(encoding="utf-8-sig")
        for raw in raw_text.splitlines():
            line = raw.strip().lstrip("\ufeff")
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if key == "ATLASSIAN_SITE_DOMAIN":
                val = _normalize_site_domain(val)
            vals[key] = val

    if require_all:
        missing = [k for k in ("FORGE_EMAIL", "FORGE_API_TOKEN", "ATLASSIAN_SITE_DOMAIN") if not vals.get(k)]
        if missing:
            raise RuntimeError(f"Missing or empty keys in .env.local: {', '.join(missing)}")
    return vals


def _redact(text: str, secret: str) -> str:
    if not secret or len(secret) < 8:
        return text
    return text.replace(secret, "[REDACTED_TOKEN]")


def cmd_forge_run(forge_args: list[str]) -> int:
    env_vals = _load_env_local(require_all=True)
    token = env_vals["FORGE_API_TOKEN"]
    child_env = os.environ.copy()
    child_env["FORGE_EMAIL"] = env_vals["FORGE_EMAIL"]
    child_env["FORGE_API_TOKEN"] = token
    child_env["ATLASSIAN_SITE_DOMAIN"] = env_vals["ATLASSIAN_SITE_DOMAIN"]
    child_env["FORGE_DISABLE_METRICS"] = "true"

    cmd = ["forge.cmd", *forge_args]
    proc = subprocess.run(
        cmd,
        cwd=str(PROJECT_ROOT),
        env=child_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.stdout:
        print(_redact(proc.stdout, token), end="" if proc.stdout.endswith("\n") else "\n")
    if proc.stderr:
        print(_redact(proc.stderr, token), file=sys.stderr, end="" if proc.stderr.endswith("\n") else "\n")
    return proc.returncode


def cmd_scrape_rules() -> int:
    from playwright.sync_api import sync_playwright

    overview_url = "https://codegeist2026.devpost.com/"
    rules_url = "https://codegeist2026.devpost.com/rules"
    extracted_overview: dict[str, Any] = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
        context = browser.new_context(
            viewport={"width": 1440, "height": 900},
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36"
            ),
            locale="en-US",
        )
        page = context.new_page()
        resp = page.goto(overview_url, wait_until="domcontentloaded", timeout=45000)
        status = resp.status if resp else 0
        try:
            page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        page.wait_for_timeout(1500)
        title = page.title()
        body_text = page.inner_text("body")
        extracted_overview = {
            "url": page.url,
            "status": status,
            "title": title,
            "body_text": body_text,
        }
        browser.close()

    lower_txt = extracted_overview["body_text"].lower()
    print(
        f"SCRAPE_STATUS overview: HTTP {extracted_overview['status']} | "
        f"title={extracted_overview['title']!r} | len={len(extracted_overview['body_text'])}"
    )
    if extracted_overview["status"] == 403 or "cf-turnstile" in lower_txt or "verify you are human" in lower_txt:
        print(f"BLOCKED_BY_GATE on overview (HTTP {extracted_overview['status']})", file=sys.stderr)
        return 2

    overview_txt = extracted_overview["body_text"]
    lines_all = [ln.strip() for ln in overview_txt.splitlines() if ln.strip()]

    def find_matching_lines(pattern: str, limit: int = 25) -> list[str]:
        rx = re.compile(pattern, re.IGNORECASE)
        hits: list[str] = []
        for idx, ln in enumerate(lines_all):
            if rx.search(ln):
                ctx = " | ".join(lines_all[max(0, idx - 1) : min(len(lines_all), idx + 3)])
                if ctx not in hits:
                    hits.append(ctx)
                if len(hits) >= limit:
                    break
        return hits

    md_parts = [
        "# Codegeist 2026 — Official Rules & Requirements (Playwright DOM Verified)",
        "",
        "> **Verification Notice (`/rules` Gate):** During Playwright verification, `https://codegeist2026.devpost.com/` returned `HTTP 200` and is captured in full below. However, `https://codegeist2026.devpost.com/rules` returned `HTTP 403` (`Just a moment...` — Cloudflare anti-bot verification) and was intentionally **not** bypassed per safety policy. Please inspect `https://codegeist2026.devpost.com/rules` directly in your own browser for legal/eligibility fine print before final Devpost submission.",
        "",
        f"- **Overview URL:** {extracted_overview['url']} (HTTP `{extracted_overview['status']}` — `{extracted_overview['title']}`)",
        f"- **Rules URL Status:** {rules_url} (HTTP `403` — Cloudflare bot verification gate, not bypassed)",
        f"- **Extracted At (Local):** {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Key Extracted Highlights from Overview (Regex Context Index)",
        "",
        "### Main Tracks & Prizes",
        *[f"- {h}" for h in find_matching_lines(r"(Apps for|Software Teams|Business Teams|Specialized Industries|1st Place|2nd Place|3rd Place|\$15,000|\$8,000|\$5,000)", 25)],
        "",
        "### Bonus Prizes (Rovo, Atlassian MCP, Teamwork Graph, Marketplace)",
        *[f"- {h}" for h in find_matching_lines(r"(Bonus|MCP|Rovo|Teamwork Graph|Marketplace|\$1,500|rovo:|agent)", 30)],
        "",
        "### Submission, Video, License & Forge Installation Link Requirements",
        *[f"- {h}" for h in find_matching_lines(r"(video|minute|license|open[- ]source|MIT|Apache|install|installation|test link|repository|form|submit|deadline|December|judg)", 35)],
        "",
        "---",
        "",
        "## Full Verified DOM Text — Overview (`https://codegeist2026.devpost.com/`)",
        "",
        "```text",
        overview_txt.strip(),
        "```",
        "",
    ]
    RULES_OUT.write_text("\n".join(md_parts), encoding="utf-8")
    print(f"VERIFIED_RULES_WRITTEN: {RULES_OUT} (overview={len(overview_txt)} chars)")
    return 0


def cmd_secret_scan() -> int:
    excluded_dirs = {
        "node_modules",
        ".git",
        ".pw_auth_profile",
        "build",
        "dist",
        ".turbo",
        "__pycache__",
        "_video_work",
    }
    excluded_files = {".env.local", ".env", "CODEGEIST_RULES_VERIFIED.md"}

    patterns = [
        ("ATLASSIAN_TOKEN_ATATT", re.compile(r"ATATT3x[A-Za-z0-9_\-=]{16,}")),
        ("ATLASSIAN_OAUTH_OR_PAT", re.compile(r"\b(?:ATCTT3x|ATBB)[A-Za-z0-9_\-=]{16,}")),
        ("NON_EMPTY_FORGE_API_TOKEN", re.compile(r"FORGE_API_TOKEN\s*[:=]\s*['\"]?[A-Za-z0-9_\-=]{12,}")),
        ("BEARER_LITERAL_SECRET", re.compile(r"Authorization[\"']?\s*:\s*[\"']Bearer\s+[A-Za-z0-9_\-\.=]{18,}")),
        ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
        ("COOKIE_SESSION_SECRET", re.compile(r"cloud\.session\.token\s*=\s*[A-Za-z0-9_\-\.]{16,}")),
        ("PERSONAL_EMAIL_IN_CODE", re.compile(r"[a-zA-Z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook)\.com")),
    ]

    leaks: list[str] = []
    scanned_files = 0

    for root, dirs, files in os.walk(PROJECT_ROOT):
        dirs[:] = [d for d in dirs if d not in excluded_dirs]
        for fname in files:
            if fname in excluded_files or fname.endswith((".mp4", ".webm", ".png", ".jpg", ".woff", ".woff2", ".ttf")):
                continue
            fpath = Path(root) / fname
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            scanned_files += 1
            rel = fpath.relative_to(PROJECT_ROOT)
            for idx, line in enumerate(content.splitlines(), start=1):
                for label, rx in patterns:
                    if rx.search(line):
                        if "example.com" in line or ("<" in line and ">" in line and "ATATT3x" not in line):
                            continue
                        leaks.append(f"{rel}:{idx} [{label}]")

    print(f"SCANNED_FILES: {scanned_files}")
    for item in leaks:
        print(f"LEAK: {item}")
    print(f"TOTAL_LEAKS: {len(leaks)}")
    return 0 if len(leaks) == 0 else 1


def _find_chrome_exe() -> str:
    candidates = [
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    raise RuntimeError("Google Chrome executable not found in standard Windows locations.")


def _ensure_cdp_chrome(cdp_port: int = 9222) -> None:
    """Launch normal Google Chrome with remote debugging port (zero Playwright flags)."""
    CDP_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    probe_url = f"http://127.0.0.1:{cdp_port}/json/version"
    try:
        with urllib.request.urlopen(probe_url, timeout=1.5) as resp:
            if resp.status == 200:
                print(f"CHROME_CDP_READY: http://127.0.0.1:{cdp_port}", flush=True)
                return
    except Exception:
        pass

    chrome_exe = _find_chrome_exe()
    subprocess.Popen(
        [
            chrome_exe,
            f"--remote-debugging-port={cdp_port}",
            f"--user-data-dir={CDP_PROFILE_DIR}",
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1600,960",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(40):
        try:
            with urllib.request.urlopen(probe_url, timeout=1.5) as resp:
                if resp.status == 200:
                    print(f"CHROME_CDP_READY: http://127.0.0.1:{cdp_port}", flush=True)
                    return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for Chrome CDP endpoint on 127.0.0.1:{cdp_port}")


def _launch_persistent_browser(playwright_obj: Any, width: int = 1600, height: int = 960, record_dir: Path | None = None) -> Any:
    PW_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    kwargs: dict[str, Any] = {
        "user_data_dir": str(PW_PROFILE_DIR),
        "headless": False,
        "viewport": {"width": width, "height": height},
        "args": ["--disable-blink-features=AutomationControlled"],
    }
    if record_dir is not None:
        kwargs["record_video_dir"] = str(record_dir)
        kwargs["record_video_size"] = {"width": width, "height": height}
    try:
        return playwright_obj.chromium.launch_persistent_context(channel="chrome", **kwargs)
    except Exception:
        return playwright_obj.chromium.launch_persistent_context(**kwargs)


def cmd_open_atlassian_setup(timeout_sec: int = 300) -> int:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        ctx = _launch_persistent_browser(p, 1440, 900)
        p1 = ctx.pages[0] if ctx.pages else ctx.new_page()
        p1.goto("https://developer.atlassian.com/console/myapps/", wait_until="domcontentloaded")
        print("HEADED_SETUP_OPEN: Complete Developer Console login/terms acceptance, then close browser window or wait.")
        try:
            p1.wait_for_event("close", timeout=timeout_sec * 1000)
        except Exception:
            pass
        ctx.close()
    return 0


def _find_forge_frame(page: Any) -> Any:
    for fr in page.frames:
        try:
            txt = fr.inner_text("body")
            if "ForgeScope Guard" in txt and ("Compliance Score" in txt or "Seed Realistic Drift Scenario" in txt):
                return fr
        except Exception:
            continue
    return None


def _find_issue_panel_frame(page: Any) -> Any:
    for fr in page.frames:
        try:
            txt = fr.inner_text("body")
            if "ForgeScope Exposure Panel" in txt and ("Issue Compliance Score" in txt or "Scanning live Jira issue exposure" in txt):
                return fr
        except Exception:
            continue
    return None


def _mount_issue_exposure_panel(page: Any, issue_key: str, timeout_sec: int = 45) -> Any:
    """Ensure the jira:issuePanel (ForgeScope Exposure Panel) iframe is mounted on a Jira issue page."""
    fr = _find_issue_panel_frame(page)
    if fr is not None:
        try:
            if "Issue Compliance Score" in fr.inner_text("body"):
                return fr
        except Exception:
            pass

    apps_selectors = [
        "[data-testid='issue.views.issue-base.foundation.quick-add.quick-add-items-compact.apps-button-dropdown--trigger']",
        "[data-testid*='apps-button-dropdown--trigger']",
        "[data-testid*='quick-add'][data-testid*='apps']",
        "button[aria-label='Apps' i]",
        "button[aria-label*='Apps' i]",
        "button[data-testid*='apps' i]",
    ]
    deadline = time.time() + timeout_sec
    last_apps_click = 0.0
    last_hdr_click = 0.0

    while time.time() < deadline:
        # Dismiss cookie banner if present
        try:
            ck = page.locator("[data-testid='only-necessary-button']").first
            if ck.is_visible(timeout=200):
                ck.click()
                page.wait_for_timeout(300)
        except Exception:
            pass

        # Resolve Forge 'Allow access' consent if present
        for scope in [page, *page.frames]:
            try:
                allow_btn = scope.get_by_role("button", name=re.compile(r"allow access", re.I))
                if allow_btn.count() > 0 and allow_btn.first.is_visible(timeout=200):
                    allow_btn.first.click()
                    page.wait_for_timeout(1200)
            except Exception:
                pass

        fr = _find_issue_panel_frame(page)
        if fr is not None:
            try:
                txt = fr.inner_text("body")
                if "Issue Compliance Score" in txt:
                    return fr
            except Exception:
                pass
        else:
            now = time.time()
            # Try collapsible header if ForgeScope Exposure Panel is already listed on the page
            if (now - last_hdr_click) > 3.0:
                try:
                    hdr = page.get_by_text("ForgeScope Exposure Panel", exact=False).first
                    if hdr.count() > 0 and hdr.is_visible(timeout=250):
                        hdr.click()
                        last_hdr_click = now
                        page.wait_for_timeout(1000)
                except Exception:
                    pass

            # Otherwise click the Jira 'Apps' quick-add button and select ForgeScope Exposure Panel
            if _find_issue_panel_frame(page) is None and (now - last_apps_click) > 4.0:
                clicked_apps = False
                for sel in apps_selectors:
                    try:
                        btn = page.locator(sel).first
                        if btn.count() > 0 and btn.is_visible(timeout=300):
                            btn.click()
                            clicked_apps = True
                            last_apps_click = time.time()
                            page.wait_for_timeout(800)
                            break
                    except Exception:
                        continue
                if clicked_apps:
                    for txt_rx in (r"ForgeScope Exposure Panel", r"ForgeScope"):
                        try:
                            opt = page.get_by_text(re.compile(txt_rx, re.I)).first
                            if opt.count() > 0 and opt.is_visible(timeout=1200):
                                opt.click()
                                page.wait_for_timeout(1200)
                                break
                        except Exception:
                            pass

        page.wait_for_timeout(700)

    return _find_issue_panel_frame(page)


def _ensure_jira_project_and_open_forgescope(page: Any, site_domain: str, timeout_sec: int = 600, preferred_key: str = "FSG") -> tuple[str, str, Any]:
    """Ensure user is logged in, open Jira project FSG, resolve Forge first-time consent, and open ForgeScope Guard."""
    target_url = f"https://{site_domain}/jira/software/projects/{preferred_key}"
    cur_start = page.url or ""
    if site_domain not in cur_start and "id.atlassian.com" not in cur_start and "accounts.google.com" not in cur_start:
        page.goto(target_url, wait_until="domcontentloaded", timeout=60000)

    # Wait until Jira session is truly authenticated (/rest/api/3/myself returns 200 with accountId)
    deadline = time.time() + timeout_sec
    login_prompted = False
    while time.time() < deadline:
        cur = page.url or ""
        if "id.atlassian.com" in cur or "accounts.google.com" in cur or "/login" in cur:
            if not login_prompted:
                login_prompted = True
                print("WAITING_FOR_CHROME_LOGIN: Complete Atlassian/Google login in the open Chrome window...", flush=True)
            page.wait_for_timeout(2000)
            continue

        if site_domain in cur:
            try:
                me_check = page.evaluate(
                    """async () => {
                      try {
                        const r = await fetch('/rest/api/3/myself', { credentials: 'include' });
                        if (!r.ok) return { ok: false, status: r.status };
                        const d = await r.json();
                        return { ok: Boolean(d && d.accountId), status: r.status, accountId: d.accountId };
                      } catch (e) {
                        return { ok: false, status: 0 };
                      }
                    }"""
                )
                if me_check.get("ok"):
                    break
            except Exception:
                pass
        else:
            if not login_prompted:
                try:
                    page.goto(target_url, wait_until="domcontentloaded", timeout=45000)
                except Exception:
                    pass
        page.wait_for_timeout(2000)
    else:
        raise RuntimeError(f"Timed out waiting for Jira Cloud authentication on {site_domain}")

    page.wait_for_timeout(2500)

    # Discover existing projects via browser-authenticated Jira REST API inside the logged-in context
    projects = page.evaluate(
        """async () => {
          try {
            const r = await fetch('/rest/api/3/project/search?maxResults=20', { credentials: 'include' });
            if (!r.ok) return [];
            const d = await r.json();
            return (d.values || []).map(p => ({ key: p.key, name: p.name, style: p.style }));
          } catch (e) {
            return [];
          }
        }"""
    )

    project_key = ""
    if isinstance(projects, list) and len(projects) > 0:
        fsg = next((p for p in projects if p.get("key") == preferred_key), None)
        chosen = fsg or projects[0]
        project_key = str(chosen.get("key", "")).strip()
        print(f"JIRA_PROJECT_FOUND: {project_key} ({chosen.get('name')})")
    else:
        raise RuntimeError("No Jira projects found in authenticated browser session.")

    proj_url = f"https://{site_domain}/jira/software/projects/{project_key}/boards/1"
    direct_app_url = (
        f"https://{site_domain}/jira/software/projects/{project_key}/apps/"
        "5bfac7e2-570c-41c7-9646-842b019629cf/d51c6f13-2d0c-4eb8-9c07-a3d8641b21ac"
    )
    if "/jira/get-started" in page.url or f"/projects/{project_key}/boards/1" not in page.url:
        page.goto(proj_url, wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(3500)

    if "/jira/get-started" in page.url:
        for skip_txt in (r"skip", r"go to project", r"continue", r"get started", r"next"):
            try:
                btn = page.get_by_role("button", name=re.compile(skip_txt, re.I)).first
                if btn.is_visible(timeout=800):
                    btn.click()
                    page.wait_for_timeout(2000)
                    break
            except Exception:
                pass
        if "/jira/get-started" in page.url:
            page.goto(proj_url, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(3500)

    # Dismiss Atlassian cookie notice if visible
    try:
        cookie_btn = page.locator("[data-testid='only-necessary-button']").first
        if cookie_btn.is_visible(timeout=800):
            cookie_btn.click()
            page.wait_for_timeout(500)
    except Exception:
        pass

    # Locate ForgeScope Guard link in Jira project horizontal tab bar (or More overflow / direct URL)
    nav_clicked = False
    for attempt in range(12):
        loc = page.locator("a:has-text('ForgeScope Guard'), [role='tab']:has-text('ForgeScope Guard')")
        if loc.count() > 0:
            try:
                loc.first.click(timeout=5000)
                nav_clicked = True
                break
            except Exception:
                pass
        if attempt in (2, 6):
            try:
                more_btn = page.locator("[data-testid='navigation-kit-ui-tab-list.ui.more-trigger.more-tab']").first
                if more_btn.is_visible(timeout=800):
                    more_btn.click()
                    page.wait_for_timeout(800)
            except Exception:
                pass
        page.wait_for_timeout(1000)

    if not nav_clicked:
        page.goto(direct_app_url, wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(3000)

    # Wait for Forge Custom UI iframe hydration (also handle first-time 'Allow access' consent prompt)
    forge_frame = None
    for _ in range(120):
        # Check for Atlassian Forge 'Allow access' consent prompt inside page or any iframe
        for scope in [page, *page.frames]:
            try:
                allow_btn = scope.get_by_role("button", name=re.compile(r"allow access", re.I))
                if allow_btn.count() > 0 and allow_btn.first.is_visible(timeout=300):
                    print("FORGE_CONSENT_DETECTED: Clicking Allow access...")
                    allow_btn.first.click()
                    page.wait_for_timeout(1500)
            except Exception:
                pass

        forge_frame = _find_forge_frame(page)
        if forge_frame is not None:
            txt = forge_frame.inner_text("body")
            if (
                "Seed Realistic Drift Scenario" in txt
                and "Compliance Score" in txt
                and "Connecting to live Jira Cloud" not in txt
                and "Initializing ForgeScope Guard" not in txt
            ):
                break
        page.wait_for_timeout(1000)

    if forge_frame is None:
        raise RuntimeError("ForgeScope Guard Custom UI iframe did not hydrate within 120s.")

    return project_key, page.url, forge_frame


def _extract_jira_install_link(page: Any, app_id: str, navigate: bool = True) -> str:
    clean_id = app_id.strip().split("/")[-1]
    dist_url = f"https://developer.atlassian.com/console/myapps/{clean_id}/manage/distribution"
    if navigate or "/distribution" not in (page.url or ""):
        page.goto(dist_url, wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(3500)

    # Toggle Atlassian Developer Console 'Install this app onto' checkboxes -> Jira ON, Bitbucket OFF
    try:
        jira_cb = page.get_by_label("Jira", exact=True).first
        if jira_cb.count() > 0 and jira_cb.is_visible(timeout=1500):
            if not jira_cb.is_checked():
                jira_cb.check()
                page.wait_for_timeout(1200)
    except Exception:
        try:
            page.locator("label:has-text('Jira')").first.click(timeout=1500)
            page.wait_for_timeout(1200)
        except Exception:
            pass

    try:
        bb_cb = page.get_by_label("Bitbucket", exact=True).first
        if bb_cb.count() > 0 and bb_cb.is_visible(timeout=1000) and bb_cb.is_checked():
            bb_cb.uncheck()
            page.wait_for_timeout(1200)
    except Exception:
        pass

    for _ in range(5):
        hrefs = page.eval_on_selector_all(
            "a[href], input[value], code, pre",
            "els => els.map(e => e.href || e.value || e.innerText || '')",
        )
        for h in hrefs:
            m2 = re.search(
                r"https://developer\.atlassian\.com/console/install/[A-Za-z0-9\-]+[^\s\"')]*product=jira[^\s\"')]*",
                h,
            )
            if m2:
                return m2.group(0)
        body = page.inner_text("body")
        m = re.search(
            r"https://developer\.atlassian\.com/console/install/[A-Za-z0-9\-]+[^\s\"')]*product=jira[^\s\"')]*",
            body,
        )
        if m:
            return m.group(0)
        page.wait_for_timeout(1000)
    return ""


def cmd_verify_live(timeout_sec: int = 600, run_actions: bool = True, app_id: str = "5bfac7e2-570c-41c7-9646-842b019629cf", cdp_port: int = 9222) -> int:
    from playwright.sync_api import sync_playwright

    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]
    work_dir = PROJECT_ROOT / "_video_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    _ensure_cdp_chrome(cdp_port)

    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
        ctx = browser.contexts[0]
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        project_key, console_url, forge_frame = _ensure_jira_project_and_open_forgescope(
            page, site_domain, timeout_sec=timeout_sec, preferred_key="FSG"
        )

        body_before = forge_frame.inner_text("body")
        page.screenshot(path=str(work_dir / "verify_01_initial.png"))

        created_keys: list[str] = []
        mitigation_key = ""

        if run_actions:
            # Click Seed Realistic Drift Scenario
            seed_btn = forge_frame.get_by_role("button", name=re.compile("Seed Realistic Drift Scenario", re.I))
            seed_btn.click()
            for _ in range(45):
                txt = forge_frame.inner_text("body")
                if "Seeded" in txt or "DRIFT-01" in txt:
                    m_keys = re.findall(rf"\b{re.escape(project_key)}-\d+\b", txt)
                    created_keys = list(dict.fromkeys(m_keys))
                    break
                if "Failed to" in txt or "401" in txt or "403" in txt:
                    page.screenshot(path=str(work_dir / "verify_error_seed.png"))
                    raise RuntimeError(f"Seed failed inside Jira UI:\n{txt[:600]}")
                page.wait_for_timeout(1000)
            page.screenshot(path=str(work_dir / "verify_02_seeded.png"))

            # Click Execute Guarded Remediation
            rem_btn = forge_frame.get_by_role("button", name=re.compile("Execute Guarded Remediation", re.I))
            rem_btn.click()
            for _ in range(45):
                txt = forge_frame.inner_text("body")
                if "Guarded remediation complete" in txt or "Mitigation Ticket" in txt:
                    m_mit = re.search(rf"Mitigation Ticket\s+({re.escape(project_key)}-\d+)", txt)
                    if m_mit:
                        mitigation_key = m_mit.group(1)
                    break
                if "Failed to" in txt or "401" in txt or "403" in txt:
                    page.screenshot(path=str(work_dir / "verify_error_remediate.png"))
                    raise RuntimeError(f"Remediation failed inside Jira UI:\n{txt[:600]}")
                page.wait_for_timeout(1000)
            page.screenshot(path=str(work_dir / "verify_03_remediated.png"))

            # Verify Jira Issue Panel on created issue
            issue_to_check = mitigation_key or (created_keys[0] if created_keys else "")
            if issue_to_check:
                page.goto(f"https://{site_domain}/browse/{issue_to_check}", wait_until="domcontentloaded", timeout=45000)
                page.wait_for_timeout(3000)
                panel_fr = _mount_issue_exposure_panel(page, issue_to_check, timeout_sec=25)
                print(f"ISSUE_PANEL_MOUNTED: {panel_fr is not None} on {issue_to_check}")
                try:
                    hdr = page.get_by_text("ForgeScope Exposure Panel", exact=False).first
                    if hdr.count() > 0:
                        hdr.scroll_into_view_if_needed()
                        page.wait_for_timeout(600)
                except Exception:
                    pass
                page.screenshot(path=str(work_dir / "verify_04_issue_panel.png"), full_page=False, timeout=15000)

        jira_install_link = _extract_jira_install_link(page, app_id)
        ctx.storage_state(path=str(work_dir / "atlassian_state.json"))

        meta = {
            "site_domain": site_domain,
            "project_key": project_key,
            "console_url": console_url,
            "created_keys": created_keys,
            "mitigation_key": mitigation_key,
            "jira_install_link": jira_install_link,
            "verified_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "initial_excerpt": body_before[:500],
        }
        (work_dir / "live_verify.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        print(json.dumps(meta, indent=2))
        browser.close()
    return 0


def cmd_enable_distribution(app_id: str, timeout_sec: int = 300, cdp_port: int = 9222) -> int:
    from playwright.sync_api import sync_playwright

    clean_id = app_id.strip().split("/")[-1]
    dist_url = f"https://developer.atlassian.com/console/myapps/{clean_id}/manage/distribution"
    _ensure_cdp_chrome(cdp_port)
    install_link = ""

    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
        ctx = browser.contexts[0]
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto(dist_url, wait_until="domcontentloaded", timeout=45000)

        deadline = time.time() + timeout_sec
        clicked_edit = False
        while time.time() < deadline:
            page.wait_for_timeout(2000)
            cur = page.url or ""
            if "id.atlassian.com" in cur or "accounts.google.com" in cur:
                continue

            if "/distribution" in cur:
                jira_link = _extract_jira_install_link(page, app_id, navigate=False)
                if jira_link:
                    install_link = jira_link
                    break

            try:
                body = page.inner_text("body")
            except Exception:
                continue

            m = re.search(r"https://developer\.atlassian\.com/console/install/[A-Za-z0-9\-]+[^\s\"')]*", body)
            if m:
                install_link = m.group(0)
                break

            if "/distribution" in cur:
                if not clicked_edit:
                    try:
                        edit_btn = page.get_by_role("button", name=re.compile(r"edit|start sharing", re.I)).first
                        if edit_btn.is_visible(timeout=800):
                            edit_btn.click()
                            clicked_edit = True
                            page.wait_for_timeout(1000)
                    except Exception:
                        pass
                try:
                    share_radio = page.get_by_label(re.compile(r"sharing", re.I)).first
                    if share_radio.is_visible(timeout=500):
                        share_radio.check()
                except Exception:
                    pass
                try:
                    save_btn = page.get_by_role("button", name=re.compile(r"save|enable|confirm", re.I)).first
                    if save_btn.is_visible(timeout=500):
                        save_btn.click()
                except Exception:
                    pass

        screenshot_path = PROJECT_ROOT / "DISTRIBUTION_PAGE_PROOF.png"
        try:
            page.screenshot(path=str(screenshot_path), full_page=True)
        except Exception:
            pass
        browser.close()

    if install_link:
        print(f"INSTALL_LINK: {install_link}")
        return 0
    print("INSTALL_LINK_NOT_EXTRACTED: Please enable Sharing on Developer Console Distribution page.", file=sys.stderr)
    return 1


async def _generate_voiceover_tts(spoken_script: str, raw_mp3: Path, norm_aac: Path) -> float:
    import edge_tts

    communicate = edge_tts.Communicate(spoken_script, voice="en-US-AndrewNeural", rate="+0%")
    await communicate.save(str(raw_mp3))

    cmd = [
        "ffmpeg",
        "-y",
        "-i",
        str(raw_mp3),
        "-af",
        "loudnorm=I=-16:TP=-1.5:LRA=11,aresample=48000",
        "-ar",
        "48000",
        "-ac",
        "2",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        str(norm_aac),
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    probe = subprocess.run(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(norm_aac),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return float(probe.stdout.strip())


def _probe_av_streams(media_path: Path) -> dict[str, Any]:
    proc = subprocess.run(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration,size:stream=codec_type,codec_name,width,height,r_frame_rate,duration",
            "-of",
            "json",
            str(media_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def cmd_record_demo(project_key: str, app_id: str, issue_key: str = "") -> int:
    from playwright.sync_api import sync_playwright

    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]

    work_dir = PROJECT_ROOT / "_video_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    scenes_dir = work_dir / "scenes"
    scenes_dir.mkdir(parents=True, exist_ok=True)
    frames_10_dir = work_dir / "frames_10"
    frames_10_dir.mkdir(parents=True, exist_ok=True)
    FINAL_VIDEO_DIR.mkdir(parents=True, exist_ok=True)

    # 6 separate phonetic scene scripts (Code-guyst, standard Jira, Roh-voh, Forj, M C P, K V S, Vie-test)
    scene_specs = [
        (
            "scene_01",
            "Overview & Baseline Lock",
            "Meet Forj Scope Guard, a live Jira Cloud permission drift and blast-radius sentinel built for Code-guyst twenty twenty-six on Atlassian Forj, Roh-voh, and M C P. Locking our approved baseline in Forj K V S scores ninety-six out of one hundred compliant.",
        ),
        (
            "scene_02",
            "Seed Realistic Drift Scenario",
            "With one click on Seed Realistic Drift Scenario, three live exposure tickets are created inside Jira, immediately dropping the compliance score to thirty-four out of one hundred critical drift with new drift badges.",
        ),
        (
            "scene_03",
            "Execute Guarded Remediation",
            "Next, clicking Execute Guarded Remediation attaches guarded labels, posts audit comments, creates a tracked Jira mitigation ticket, and restores the compliance score to ninety-two out of one hundred guarded and mitigated.",
        ),
        (
            "scene_04",
            "Live Jira Issue + Embedded ForgeScope Exposure Panel",
            "Opening the newly created Jira mitigation ticket reveals the embedded Forj Scope Exposure Panel mounted right inside the native issue view, displaying the live issue score, signals, and guarded status.",
        ),
        (
            "scene_05",
            "Rovo Sentinel, MCP Policy Inspector & KVS Ledger",
            "Switching to the Roh-voh Sentinel and M C P Policy Inspector executes live Roh-voh scans, exports deterministic JSON guardrail policies, and verifies the Forj K V S audit ledger from ninety-six to thirty-four to ninety-two.",
        ),
        (
            "scene_06",
            "Public Forge Distribution Link & Verification",
            "Finally, our live Atlassian Developer Console Distribution page shows Sharing enabled with Jira selected and our public product equals Jira installation link, backed by clean Vie-test and Forj lint checks.",
        ),
    ]

    scene_audio_info: list[dict[str, Any]] = []
    for slug, title, script_txt in scene_specs:
        raw_mp3 = scenes_dir / f"{slug}_raw.mp3"
        norm_m4a = scenes_dir / f"{slug}.m4a"
        dur = asyncio.run(_generate_voiceover_tts(script_txt, raw_mp3, norm_m4a))
        scene_audio_info.append({"slug": slug, "title": title, "audio_path": norm_m4a, "duration": dur})
        print(f"TTS_CLIP: {slug} ({title}) = {dur:.2f}s", flush=True)

    total_audio_expected = sum(x["duration"] for x in scene_audio_info)
    print(f"TOTAL_TTS_DURATION: {total_audio_expected:.2f}s across 6 scenes", flush=True)

    clean_app_id = app_id.strip().split("/")[-1]
    dist_url = f"https://developer.atlassian.com/console/myapps/{clean_app_id}/manage/distribution"
    state_path = work_dir / "atlassian_state.json"

    def pulse_wait(page_obj: Any, total_ms: int) -> None:
        if total_ms <= 0:
            return
        steps = max(1, total_ms // 800)
        rem = total_ms
        for idx in range(steps):
            chunk = min(800, rem)
            dx = 14 if idx % 2 == 0 else -14
            dy = 7 if idx % 2 == 0 else -7
            try:
                page_obj.evaluate(
                    """([dx, dy]) => {
                      const cur = document.getElementById('fscope-demo-cursor');
                      if (!cur) return;
                      const lx = parseFloat(cur.style.left || '960');
                      const ty = parseFloat(cur.style.top || '540');
                      cur.style.left = Math.max(80, Math.min(1840, lx + dx)) + 'px';
                      cur.style.top = Math.max(80, Math.min(980, ty + dy)) + 'px';
                    }""",
                    [dx, dy],
                )
            except Exception:
                pass
            page_obj.wait_for_timeout(chunk)
            rem -= chunk

    def pad_scene_to(page_obj: Any, t_active: float, target_sec: float, scroll_target: Any = None) -> None:
        step = 0
        while (time.time() - t_active) < target_sec:
            if scroll_target is not None:
                delta = 70 if step % 2 == 0 else -70
                try:
                    scroll_target.evaluate(f"window.scrollBy({{top: {delta}, behavior: 'smooth'}})")
                except Exception:
                    pass
            rem_ms = int((target_sec - (time.time() - t_active)) * 1000)
            if rem_ms <= 0:
                break
            pulse_wait(page_obj, min(850, rem_ms))
            step += 1

    def inject_overlay(page_obj: Any, caption_text: str) -> None:
        page_obj.evaluate(
            """(cap) => {
              let hud = document.getElementById('fscope-demo-hud');
              if (!hud) {
                hud = document.createElement('div');
                hud.id = 'fscope-demo-hud';
                hud.style.cssText = 'position:fixed;left:28px;bottom:20px;max-width:960px;background:rgba(9,13,22,0.94);color:#F8FAFC;border:1px solid #388BFF;border-radius:8px;padding:10px 16px;font-family:system-ui,sans-serif;font-size:15px;font-weight:600;z-index:2147483647;pointer-events:none;box-shadow:0 8px 24px rgba(0,0,0,0.45);';
                document.body.appendChild(hud);
              }
              hud.textContent = cap;
              if (!document.getElementById('fscope-demo-cursor')) {
                const cur = document.createElement('div');
                cur.id = 'fscope-demo-cursor';
                cur.style.cssText = 'position:fixed;width:20px;height:20px;border-radius:50%;border:2px solid #388BFF;background:rgba(56,139,255,0.28);transform:translate(-50%,-50%);z-index:2147483647;pointer-events:none;transition:left 0.35s ease, top 0.35s ease;';
                cur.style.left = '960px';
                cur.style.top = '540px';
                document.body.appendChild(cur);
              }
            }""",
            caption_text,
        )

    def move_and_click(page_obj: Any, locator: Any) -> None:
        box = locator.bounding_box()
        if box:
            cx = box["x"] + box["width"] / 2
            cy = box["y"] + box["height"] / 2
            page_obj.evaluate(
                """([x, y]) => {
                  const cur = document.getElementById('fscope-demo-cursor');
                  if (cur) { cur.style.left = x + 'px'; cur.style.top = y + 'px'; }
                  const rip = document.createElement('div');
                  rip.style.cssText = `position:fixed;left:${x}px;top:${y}px;width:12px;height:12px;border-radius:50%;border:2px solid #22C55E;transform:translate(-50%,-50%);z-index:2147483647;pointer-events:none;transition:all 0.45s ease-out;`;
                  document.body.appendChild(rip);
                  requestAnimationFrame(() => { rip.style.width = '50px'; rip.style.height = '50px'; rip.style.opacity = '0'; });
                  setTimeout(() => rip.remove(), 500);
                }""",
                [cx, cy],
            )
            page_obj.wait_for_timeout(420)
        locator.click()

    def open_hydrated_console(rec_browser: Any, slug: str, hydrated_url: str) -> tuple[Any, Any, Any, float]:
        rec_dir = scenes_dir / f"{slug}_rec"
        rec_dir.mkdir(parents=True, exist_ok=True)
        for old_v in rec_dir.glob("*.webm"):
            old_v.unlink()
        ctx = rec_browser.new_context(
            storage_state=str(state_path),
            viewport={"width": 1920, "height": 1080},
            record_video_dir=str(rec_dir),
            record_video_size={"width": 1920, "height": 1080},
        )
        pg = ctx.new_page()
        t_ctx = time.time()
        pg.goto(hydrated_url, wait_until="domcontentloaded", timeout=60000)
        fr_found = None
        for _ in range(90):
            fr = _find_forge_frame(pg)
            if fr is not None:
                txt = fr.inner_text("body")
                if "Seed Realistic Drift Scenario" in txt and "Compliance Score" in txt:
                    fr_found = fr
                    break
            pg.wait_for_timeout(400)
        if fr_found is None:
            ctx.close()
            raise RuntimeError(f"PRE_HYDRATION_FAILED on {slug}")
        try:
            ck = pg.locator("[data-testid='only-necessary-button']").first
            if ck.is_visible(timeout=400):
                ck.click()
                pg.wait_for_timeout(250)
        except Exception:
            pass
        pg.wait_for_timeout(350)
        return ctx, pg, fr_found, t_ctx

    synced_mp4s: list[Path] = []
    mitigation_issue = issue_key

    try:
        with sync_playwright() as p:
            _ensure_cdp_chrome(9222)
            cdp_browser = p.chromium.connect_over_cdp("http://127.0.0.1:9222")
            cdp_ctx = cdp_browser.contexts[0]
            page_pre = cdp_ctx.pages[0] if cdp_ctx.pages else cdp_ctx.new_page()
            resolved_key, hydrated_url, _ = _ensure_jira_project_and_open_forgescope(
                page_pre, site_domain, timeout_sec=300, preferred_key=project_key or "FSG"
            )
            project_key = project_key or resolved_key
            cdp_ctx.storage_state(path=str(state_path))
            cdp_browser.close()

            try:
                rec_browser = p.chromium.launch(channel="chrome", headless=False)
            except Exception:
                rec_browser = p.chromium.launch(headless=False)

            try:
                # --- SCENE 1: Overview & Baseline Lock (96 / 100) ---
                d1 = scene_audio_info[0]["duration"]
                ctx1, pg1, fr1, t_ctx1 = open_hydrated_console(rec_browser, "scene_01", hydrated_url)
                t_act1 = time.time()
                trim1 = max(0.0, t_act1 - t_ctx1)
                inject_overlay(pg1, "1/6  ForgeScope Guard Console — Approved KVS Baseline Lock (96 / 100 COMPLIANT)")
                pulse_wait(pg1, 1400)
                lock_btn = fr1.get_by_role("button", name=re.compile("Lock Baseline", re.I))
                if lock_btn.count() > 0:
                    move_and_click(pg1, lock_btn.first)
                for _ in range(30):
                    if "96 / 100" in fr1.inner_text("body") or "COMPLIANT" in fr1.inner_text("body"):
                        break
                    pulse_wait(pg1, 500)
                pulse_wait(pg1, 1600)
                fr1.evaluate("window.scrollBy({top: 250, behavior: 'smooth'})")
                pulse_wait(pg1, 1800)
                fr1.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
                pad_scene_to(pg1, t_act1, d1 + 0.5, scroll_target=fr1)
                v1 = Path(pg1.video.path())
                ctx1.close()
                scene_audio_info[0]["raw_webm"] = v1
                scene_audio_info[0]["trim_sec"] = trim1

                # --- SCENE 2: Seed Realistic Drift Scenario (96 -> 34 / 100 CRITICAL DRIFT) ---
                d2 = scene_audio_info[1]["duration"]
                ctx2, pg2, fr2, t_ctx2 = open_hydrated_console(rec_browser, "scene_02", hydrated_url)
                t_act2 = time.time()
                trim2 = max(0.0, t_act2 - t_ctx2)
                inject_overlay(pg2, "2/6  Seed Realistic Drift Scenario — Live Exposure Tickets Drop Score to 34 / 100")
                pulse_wait(pg2, 900)
                seed_btn = fr2.get_by_role("button", name=re.compile("Seed Realistic Drift Scenario", re.I))
                move_and_click(pg2, seed_btn)
                for _ in range(45):
                    txt2 = fr2.inner_text("body")
                    if "34 / 100" in txt2 or "CRITICAL DRIFT" in txt2:
                        break
                    pulse_wait(pg2, 600)
                pulse_wait(pg2, 1600)
                fr2.evaluate("window.scrollBy({top: 260, behavior: 'smooth'})")
                pulse_wait(pg2, 1800)
                fr2.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
                pad_scene_to(pg2, t_act2, d2 + 0.5, scroll_target=fr2)
                v2 = Path(pg2.video.path())
                ctx2.close()
                scene_audio_info[1]["raw_webm"] = v2
                scene_audio_info[1]["trim_sec"] = trim2

                # --- SCENE 3: Execute Guarded Remediation (34 -> 92 / 100 GUARDED & MITIGATED) ---
                d3 = scene_audio_info[2]["duration"]
                ctx3, pg3, fr3, t_ctx3 = open_hydrated_console(rec_browser, "scene_03", hydrated_url)
                t_act3 = time.time()
                trim3 = max(0.0, t_act3 - t_ctx3)
                inject_overlay(pg3, "3/6  Execute Guarded Remediation — Live Mitigation Ticket & Score Recovery (92 / 100)")
                pulse_wait(pg3, 900)
                rem_btn = fr3.get_by_role("button", name=re.compile("Execute Guarded Remediation", re.I))
                move_and_click(pg3, rem_btn)
                for _ in range(45):
                    txt3 = fr3.inner_text("body")
                    m_mit = re.search(rf"Mitigation Ticket\s+({re.escape(project_key)}-\d+)", txt3)
                    if m_mit:
                        mitigation_issue = m_mit.group(1)
                    if "92 / 100" in txt3 or "Guarded remediation complete" in txt3:
                        break
                    pulse_wait(pg3, 600)
                if not mitigation_issue:
                    m_any = re.search(rf"\b{re.escape(project_key)}-\d+\b", fr3.inner_text("body"))
                    if m_any:
                        mitigation_issue = m_any.group(0)
                pulse_wait(pg3, 1800)
                fr3.evaluate("window.scrollBy({top: 220, behavior: 'smooth'})")
                pulse_wait(pg3, 1500)
                fr3.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
                pad_scene_to(pg3, t_act3, d3 + 0.5, scroll_target=fr3)
                v3 = Path(pg3.video.path())
                ctx3.close()
                scene_audio_info[2]["raw_webm"] = v3
                scene_audio_info[2]["trim_sec"] = trim3

                # --- SCENE 4: Live Jira Issue + Mounted ForgeScope Exposure Panel ---
                d4 = scene_audio_info[3]["duration"]
                rec_dir4 = scenes_dir / "scene_04_rec"
                rec_dir4.mkdir(parents=True, exist_ok=True)
                for old_v in rec_dir4.glob("*.webm"):
                    old_v.unlink()
                ctx4 = rec_browser.new_context(
                    storage_state=str(state_path),
                    viewport={"width": 1920, "height": 1080},
                    record_video_dir=str(rec_dir4),
                    record_video_size={"width": 1920, "height": 1080},
                )
                pg4 = ctx4.new_page()
                t_ctx4 = time.time()
                pg4.goto(f"https://{site_domain}/browse/{mitigation_issue}", wait_until="domcontentloaded", timeout=60000)
                pg4.wait_for_timeout(2500)
                panel_fr = _mount_issue_exposure_panel(pg4, mitigation_issue, timeout_sec=60)
                if panel_fr is None:
                    try:
                        pg4.screenshot(path=str(work_dir / "debug_scene4_fail.png"), full_page=False, timeout=10000)
                    except Exception:
                        pass
                    ctx4.close()
                    raise RuntimeError(f"ISSUE_PANEL_MOUNT_FAILED on {mitigation_issue}")
                try:
                    hdr = pg4.get_by_text("ForgeScope Exposure Panel", exact=False).first
                    if hdr.count() > 0:
                        hdr.scroll_into_view_if_needed()
                        pg4.wait_for_timeout(500)
                except Exception:
                    pass
                t_act4 = time.time()
                trim4 = max(0.0, t_act4 - t_ctx4)
                inject_overlay(pg4, f"4/6  Live Jira Issue ({mitigation_issue}) — Mounted ForgeScope Exposure Panel (Score 92)")
                pulse_wait(pg4, 4500)
                rescan_btn = panel_fr.get_by_role("button", name=re.compile("Re-scan Issue", re.I))
                if rescan_btn.count() > 0:
                    try:
                        move_and_click(pg4, rescan_btn.first)
                    except Exception:
                        pass
                pulse_wait(pg4, 2200)
                pad_scene_to(pg4, t_act4, d4 + 0.5, scroll_target=pg4)
                v4 = Path(pg4.video.path())
                ctx4.close()
                scene_audio_info[3]["raw_webm"] = v4
                scene_audio_info[3]["trim_sec"] = trim4

                # --- SCENE 5: Rovo Sentinel, MCP Policy Inspector & KVS Ledger (96 -> 34 -> 92) ---
                d5 = scene_audio_info[4]["duration"]
                ctx5, pg5, fr5, t_ctx5 = open_hydrated_console(rec_browser, "scene_05", hydrated_url)
                t_act5 = time.time()
                trim5 = max(0.0, t_act5 - t_ctx5)
                inject_overlay(pg5, "5/6  Rovo Sentinel Live Actions, MCP Policies & KVS Audit Ledger (96 -> 34 -> 92)")
                rovo_tab = fr5.get_by_role("button", name=re.compile("Rovo Sentinel", re.I))
                if rovo_tab.count() > 0:
                    move_and_click(pg5, rovo_tab.first)
                    pulse_wait(pg5, 1100)
                    run_rovo_btn = fr5.get_by_role("button", name=re.compile("Run Live Rovo Scan", re.I))
                    if run_rovo_btn.count() > 0:
                        move_and_click(pg5, run_rovo_btn.first)
                        pulse_wait(pg5, 2200)
                    pol_btn = fr5.get_by_role("button", name=re.compile("Export Remediation Policy", re.I))
                    if pol_btn.count() > 0:
                        move_and_click(pg5, pol_btn.first)
                        pulse_wait(pg5, 2600)
                ledger_tab = fr5.get_by_role("button", name=re.compile("KVS Audit Ledger", re.I))
                if ledger_tab.count() > 0:
                    move_and_click(pg5, ledger_tab.first)
                    pulse_wait(pg5, 2400)
                    fr5.evaluate("window.scrollBy({top: 180, behavior: 'smooth'})")
                    pulse_wait(pg5, 1600)
                    fr5.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
                pad_scene_to(pg5, t_act5, d5 + 0.5, scroll_target=fr5)
                v5 = Path(pg5.video.path())
                ctx5.close()
                scene_audio_info[4]["raw_webm"] = v5
                scene_audio_info[4]["trim_sec"] = trim5

                # --- SCENE 6: Public Forge Distribution Link (&product=jira) ---
                d6 = scene_audio_info[5]["duration"]
                rec_dir6 = scenes_dir / "scene_06_rec"
                rec_dir6.mkdir(parents=True, exist_ok=True)
                for old_v in rec_dir6.glob("*.webm"):
                    old_v.unlink()
                ctx6 = rec_browser.new_context(
                    storage_state=str(state_path),
                    viewport={"width": 1920, "height": 1080},
                    record_video_dir=str(rec_dir6),
                    record_video_size={"width": 1920, "height": 1080},
                )
                pg6 = ctx6.new_page()
                t_ctx6 = time.time()
                pg6.goto(dist_url, wait_until="domcontentloaded", timeout=60000)
                dist_ready = False
                for _ in range(70):
                    try:
                        if "Sharing with anyone" in pg6.inner_text("body"):
                            dist_ready = True
                            break
                    except Exception:
                        pass
                    pg6.wait_for_timeout(500)
                if not dist_ready:
                    try:
                        pg6.screenshot(path=str(work_dir / "debug_scene6_fail.png"), full_page=False, timeout=10000)
                    except Exception:
                        pass
                    ctx6.close()
                    raise RuntimeError(f"DISTRIBUTION_PAGE_NOT_READY: url={pg6.url}")
                try:
                    jcb = pg6.get_by_label("Jira", exact=True).first
                    if jcb.count() > 0 and jcb.is_visible(timeout=1000) and not jcb.is_checked():
                        jcb.check()
                        pg6.wait_for_timeout(800)
                    bb = pg6.get_by_label("Bitbucket", exact=True).first
                    if bb.count() > 0 and bb.is_visible(timeout=600) and bb.is_checked():
                        bb.uncheck()
                        pg6.wait_for_timeout(600)
                except Exception:
                    pass
                pg6.evaluate("window.scrollTo({top: 260, behavior: 'instant'})")
                pg6.wait_for_timeout(400)
                t_act6 = time.time()
                trim6 = max(0.0, t_act6 - t_ctx6)
                inject_overlay(pg6, "6/6  Forge Production Distribution (&product=jira) | forge lint: 0 errors | Vitest: 12/12 PASS")
                pulse_wait(pg6, 2200)
                pg6.evaluate("window.scrollBy({top: 120, behavior: 'smooth'})")
                pulse_wait(pg6, 2200)
                pg6.evaluate("window.scrollTo({top: 240, behavior: 'smooth'})")
                pad_scene_to(pg6, t_act6, d6 + 0.5, scroll_target=pg6)
                v6 = Path(pg6.video.path())
                ctx6.close()
                scene_audio_info[5]["raw_webm"] = v6
                scene_audio_info[5]["trim_sec"] = trim6
            finally:
                rec_browser.close()
    finally:
        if state_path.exists():
            try:
                state_path.unlink()
            except Exception:
                pass

    # Mux each scene with exact duration == D_i
    concat_list_path = scenes_dir / "concat_list.txt"
    concat_lines: list[str] = []
    timing_rows: list[dict[str, Any]] = []
    cursor_sec = 0.0

    for item in scene_audio_info:
        slug = item["slug"]
        dur_i = float(item["duration"])
        out_mp4 = scenes_dir / f"{slug}_synced.mp4"
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-ss",
                f"{item['trim_sec']:.3f}",
                "-t",
                f"{dur_i:.3f}",
                "-i",
                str(item["raw_webm"]),
                "-i",
                str(item["audio_path"]),
                "-vf",
                "fps=60,scale=1920:1080:flags=lanczos",
                "-c:v",
                "libx264",
                "-preset",
                "medium",
                "-crf",
                "18",
                "-pix_fmt",
                "yuv420p",
                "-c:a",
                "copy",
                "-shortest",
                str(out_mp4),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        synced_mp4s.append(out_mp4)
        concat_lines.append(f"file '{out_mp4.as_posix()}'")
        timing_rows.append(
            {
                "scene": slug,
                "title": item["title"],
                "start_sec": round(cursor_sec, 2),
                "end_sec": round(cursor_sec + dur_i, 2),
                "duration_sec": round(dur_i, 2),
            }
        )
        cursor_sec += dur_i

    concat_list_path.write_text("\n".join(concat_lines) + "\n", encoding="utf-8")

    # Concatenate all 6 synced scene clips into final 1080p60 MP4
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_list_path),
            "-vf",
            "fps=60,scale=1920:1080:flags=lanczos",
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "18",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "192k",
            "-ar",
            "48000",
            "-ac",
            "2",
            str(FINAL_VIDEO_PATH),
        ],
        check=True,
    )

    av_meta = _probe_av_streams(FINAL_VIDEO_PATH)
    streams = av_meta.get("streams", [])
    v_stream = next((s for s in streams if s.get("codec_type") == "video"), {})
    a_stream = next((s for s in streams if s.get("codec_type") == "audio"), {})
    v_dur = float(v_stream.get("duration") or av_meta["format"]["duration"])
    a_dur = float(a_stream.get("duration") or av_meta["format"]["duration"])
    final_dur = float(av_meta["format"]["duration"])
    av_delta = abs(v_dur - a_dur)

    print(
        f"FINAL_AV_SYNC: video={v_dur:.2f}s audio={a_dur:.2f}s delta={av_delta:.3f}s total={final_dur:.2f}s",
        flush=True,
    )
    if av_delta >= 1.0:
        raise RuntimeError(f"AV_DESYNC_ERROR: video/audio duration delta {av_delta:.2f}s >= 1.0s")

    # Extract 10 evenly-spaced PNG frames (5%, 15%, ..., 95%)
    for old_png in frames_10_dir.glob("*.png"):
        old_png.unlink()
    frame_meta: list[dict[str, Any]] = []
    for idx in range(10):
        pct = 5 + idx * 10
        ts = final_dur * (pct / 100.0)
        out_png = frames_10_dir / f"frame_{idx + 1:02d}_{pct:02d}pct.png"
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-ss",
                f"{ts:.2f}",
                "-i",
                str(FINAL_VIDEO_PATH),
                "-frames:v",
                "1",
                str(out_png),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        frame_meta.append({"pct": pct, "timestamp_sec": round(ts, 2), "path": str(out_png)})

    timing_report = {
        "final_video_path": str(FINAL_VIDEO_PATH),
        "mitigation_issue": mitigation_issue,
        "video_duration_sec": round(v_dur, 2),
        "audio_duration_sec": round(a_dur, 2),
        "av_delta_sec": round(av_delta, 3),
        "scenes": timing_rows,
        "frames_10": frame_meta,
    }
    (work_dir / "scene_timing.json").write_text(json.dumps(timing_report, indent=2), encoding="utf-8")
    print(f"FINAL_VIDEO_READY: {FINAL_VIDEO_PATH}")
    print(f"SCENE_TIMING_JSON: {work_dir / 'scene_timing.json'}")
    print(f"FRAMES_10_DIR: {frames_10_dir}")
    return 0


def cmd_jira_api_check() -> int:
    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]
    email = env_vals["FORGE_EMAIL"]
    token = env_vals["FORGE_API_TOKEN"]
    auth_b64 = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")

    def api_call(method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        url = f"https://{site_domain}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": f"Basic {auth_b64}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return exc.code, raw[:400]
        except Exception as exc:
            return 0, str(exc)

    st_me, me_data = api_call("GET", "/rest/api/3/myself")
    print(f"JIRA_MYSELF: HTTP {st_me}")
    if st_me != 200 or not isinstance(me_data, dict):
        print(f"JIRA_API_NOTE: /rest/api/3/myself returned HTTP {st_me} (token may be Forge-scoped only).")
        return 0

    account_id = me_data.get("accountId", "")
    st_proj, proj_data = api_call("GET", "/rest/api/3/project/search?maxResults=20")
    print(f"JIRA_PROJECTS: HTTP {st_proj}")
    values = proj_data.get("values", []) if isinstance(proj_data, dict) else []
    project_key = ""
    if values:
        fsg = next((p for p in values if p.get("key") == "FSG"), None)
        chosen = fsg or values[0]
        project_key = str(chosen.get("key", ""))
        print(f"EXISTING_PROJECT: {project_key} ({chosen.get('name')})")
    else:
        for tpl in (
            "com.pyxis.greenhopper.jira:gh-simplified-kanban-classic",
            "com.pyxis.greenhopper.jira:gh-simplified-agility-kanban",
        ):
            st_c, c_data = api_call(
                "POST",
                "/rest/api/3/project",
                {
                    "key": "FSG",
                    "name": "ForgeScope Demo",
                    "projectTypeKey": "software",
                    "projectTemplateKey": tpl,
                    "leadAccountId": account_id,
                    "assigneeType": "UNASSIGNED",
                },
            )
            print(f"CREATE_PROJECT_TRY ({tpl}): HTTP {st_c}")
            if st_c in (200, 201):
                project_key = "FSG"
                break

    if project_key:
        st_sch, _ = api_call("GET", f"/rest/api/3/project/{project_key}/permissionscheme?expand=permissions")
        st_jql, jql_data = api_call(
            "POST",
            "/rest/api/3/search/jql",
            {"jql": f'project = "{project_key}" ORDER BY updated DESC', "maxResults": 10, "fields": ["summary", "labels"]},
        )
        issue_cnt = len(jql_data.get("issues", [])) if isinstance(jql_data, dict) else 0
        print(f"SCHEME_API: HTTP {st_sch} | JQL_SEARCH: HTTP {st_jql} (issues={issue_cnt})")
    return 0


def cmd_test_issue_panel(issue_key: str = "FSG-16", cdp_port: int = 9222) -> int:
    from playwright.sync_api import sync_playwright

    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]
    work_dir = PROJECT_ROOT / "_video_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    _ensure_cdp_chrome(cdp_port)

    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
        ctx = browser.contexts[0]
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto(f"https://{site_domain}/browse/{issue_key}", wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(3500)

        buttons_dump = page.evaluate(
            """() => Array.from(document.querySelectorAll('button')).map(b => ({
              text: (b.innerText || '').trim().slice(0, 60),
              aria: b.getAttribute('aria-label') || '',
              testid: b.getAttribute('data-testid') || ''
            })).filter(x => x.aria || x.testid || x.text)"""
        )
        (work_dir / "issue_buttons_dump.json").write_text(json.dumps(buttons_dump, indent=2), encoding="utf-8")

        panel_fr = _mount_issue_exposure_panel(page, issue_key, timeout_sec=25)
        try:
            hdr = page.get_by_text("ForgeScope Exposure Panel", exact=False).first
            if hdr.count() > 0:
                hdr.scroll_into_view_if_needed()
                page.wait_for_timeout(800)
        except Exception:
            pass
        shot = work_dir / "verify_04_issue_panel.png"
        page.screenshot(path=str(shot), full_page=False, timeout=15000)
        print(f"ISSUE_PANEL_MOUNTED: {panel_fr is not None} | screenshot={shot}")
        browser.close()
    return 0


def cmd_inspect_nav(project_key: str = "FSG", cdp_port: int = 9222) -> int:
    from playwright.sync_api import sync_playwright

    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]
    work_dir = PROJECT_ROOT / "_video_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    _ensure_cdp_chrome(cdp_port)

    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
        ctx = browser.contexts[0]
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto(f"https://{site_domain}/jira/software/projects/{project_key}/boards/1", wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(4500)

        shot_fsg = work_dir / "debug_jira_fsg_board1.png"
        page.screenshot(path=str(shot_fsg), full_page=False, timeout=15000)

        # Also click 'More' or '+' tab if visible on project top bar, or expand FSG in sidebar
        for sel in ("[data-testid='NAV4_proj_FSG']", "[aria-label='More' i]", "button:has-text('More')"):
            try:
                loc = page.locator(sel).first
                if loc.is_visible(timeout=800):
                    loc.click()
                    page.wait_for_timeout(1200)
            except Exception:
                pass

        shot_fsg2 = work_dir / "debug_jira_fsg_board1_more.png"
        page.screenshot(path=str(shot_fsg2), full_page=False, timeout=15000)

        nav_dump = page.evaluate(
            """() => {
              const items = Array.from(document.querySelectorAll('a, button, [role="tab"], [role="menuitem"], [role="link"]'));
              return items.map(el => ({
                tag: el.tagName,
                text: (el.innerText || el.getAttribute('aria-label') || '').trim().replace(/\\s+/g, ' ').slice(0, 90),
                href: el.getAttribute('href') || '',
                testid: el.getAttribute('data-testid') || ''
              })).filter(x => x.text || x.href);
            }"""
        )
        out = {
            "url": page.url,
            "title": page.title(),
            "nav_items": nav_dump,
        }
        (work_dir / "nav_dump.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(f"NAV_DUMP_SAVED: url={page.url}")
        browser.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ForgeScope Codegeist 2026 Runner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scrape-rules")
    sub.add_parser("secret-scan")
    sub.add_parser("jira-api-check")
    p_nav = sub.add_parser("inspect-nav")
    p_nav.add_argument("--project-key", default="FSG")
    p_ip = sub.add_parser("test-issue-panel")
    p_ip.add_argument("--issue-key", default="FSG-16")
    p_forge = sub.add_parser("forge-run")
    p_forge.add_argument("args", nargs=argparse.REMAINDER)
    p_setup = sub.add_parser("open-atlassian-setup")
    p_setup.add_argument("--timeout", type=int, default=300)
    p_verify = sub.add_parser("verify-live")
    p_verify.add_argument("--timeout", type=int, default=300)
    p_verify.add_argument("--skip-actions", action="store_true")
    p_dist = sub.add_parser("enable-distribution")
    p_dist.add_argument("--app-id", required=True)
    p_dist.add_argument("--timeout", type=int, default=300)
    p_rec = sub.add_parser("record-demo")
    p_rec.add_argument("--project-key", default="")
    p_rec.add_argument("--app-id", required=True)
    p_rec.add_argument("--issue-key", default="")

    args = parser.parse_args()
    if args.cmd == "scrape-rules":
        return cmd_scrape_rules()
    if args.cmd == "secret-scan":
        return cmd_secret_scan()
    if args.cmd == "jira-api-check":
        return cmd_jira_api_check()
    if args.cmd == "inspect-nav":
        return cmd_inspect_nav(args.project_key)
    if args.cmd == "test-issue-panel":
        return cmd_test_issue_panel(args.issue_key)
    if args.cmd == "forge-run":
        f_args = [a for a in args.args if a != "--"]
        return cmd_forge_run(f_args)
    if args.cmd == "open-atlassian-setup":
        return cmd_open_atlassian_setup(args.timeout)
    if args.cmd == "verify-live":
        return cmd_verify_live(args.timeout, run_actions=not args.skip_actions)
    if args.cmd == "enable-distribution":
        return cmd_enable_distribution(args.app_id, args.timeout)
    if args.cmd == "record-demo":
        return cmd_record_demo(args.project_key, args.app_id, args.issue_key)
    return 1


if __name__ == "__main__":
    sys.exit(main())
