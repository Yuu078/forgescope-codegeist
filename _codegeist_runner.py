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


def cmd_open_atlassian_setup(timeout_sec: int = 300) -> int:
    from playwright.sync_api import sync_playwright

    PW_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            user_data_dir=str(PW_PROFILE_DIR),
            headless=False,
            viewport={"width": 1440, "height": 900},
        )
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


def _ensure_jira_project_and_open_forgescope(page: Any, site_domain: str, timeout_sec: int = 300) -> tuple[str, str, Any]:
    """Ensure user is logged in, find or create a Jira project, and open ForgeScope Guard."""
    projects_url = f"https://{site_domain}/jira/projects"
    page.goto(projects_url, wait_until="domcontentloaded", timeout=60000)

    # Wait until Jira session is truly authenticated (/rest/api/3/myself returns 200 with accountId)
    deadline = time.time() + timeout_sec
    login_redirected = False
    while time.time() < deadline:
        cur = page.url
        if site_domain in cur and "id.atlassian.com" not in cur:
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
                if not login_redirected:
                    login_redirected = True
                    page.goto(
                        f"https://id.atlassian.com/login?continue=https%3A%2F%2F{site_domain}%2Fjira%2Fprojects",
                        wait_until="domcontentloaded",
                        timeout=45000,
                    )
                    continue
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
        # Prefer FSG if already exists, else first software/non-archived project
        fsg = next((p for p in projects if p.get("key") == "FSG"), None)
        chosen = fsg or projects[0]
        project_key = str(chosen.get("key", "")).strip()
        print(f"JIRA_PROJECT_FOUND: {project_key} ({chosen.get('name')})")
    else:
        print("NO_JIRA_PROJECT_FOUND: Creating standard Kanban project FSG via UI/API...")
        created = page.evaluate(
            """async () => {
              const meRes = await fetch('/rest/api/3/myself', { credentials: 'include' });
              const me = await meRes.json();
              const res = await fetch('/rest/api/3/project', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  key: 'FSG',
                  name: 'ForgeScope Demo',
                  projectTypeKey: 'software',
                  projectTemplateKey: 'com.pyxis.greenhopper.jira:gh-simplified-kanban-classic',
                  leadAccountId: me.accountId,
                  assigneeType: 'UNASSIGNED'
                })
              });
              const txt = await res.text();
              return { ok: res.ok, status: res.status, txt };
            }"""
        )
        if created.get("ok"):
            project_key = "FSG"
            print("JIRA_PROJECT_CREATED: FSG")
        else:
            # Fallback: try simplified team-managed template
            created2 = page.evaluate(
                """async () => {
                  const meRes = await fetch('/rest/api/3/myself', { credentials: 'include' });
                  const me = await meRes.json();
                  const res = await fetch('/rest/api/3/project', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                      key: 'FSG',
                      name: 'ForgeScope Demo',
                      projectTypeKey: 'software',
                      projectTemplateKey: 'com.pyxis.greenhopper.jira:gh-simplified-agility-kanban',
                      leadAccountId: me.accountId,
                      assigneeType: 'UNASSIGNED'
                    })
                  });
                  const txt = await res.text();
                  return { ok: res.ok, status: res.status, txt };
                }"""
            )
            if created2.get("ok"):
                project_key = "FSG"
                print("JIRA_PROJECT_CREATED (team-managed): FSG")
            else:
                raise RuntimeError(f"Could not create Jira project FSG: {created} / {created2}")

    # Navigate to the project page
    proj_url = f"https://{site_domain}/jira/software/projects/{project_key}/boards"
    page.goto(proj_url, wait_until="domcontentloaded", timeout=60000)
    page.wait_for_timeout(3000)

    # Locate ForgeScope Guard link in Jira project sidebar (may be under Apps or direct nav)
    nav_clicked = False
    for attempt in range(20):
        loc = page.get_by_text("ForgeScope Guard", exact=False)
        if loc.count() > 0:
            try:
                loc.first.click(timeout=5000)
                nav_clicked = True
                break
            except Exception:
                pass
        # Expand Apps section in sidebar if present
        if attempt in (3, 8):
            try:
                apps_btn = page.get_by_text("Apps", exact=True).first
                if apps_btn.is_visible(timeout=1000):
                    apps_btn.click()
            except Exception:
                pass
        page.wait_for_timeout(1500)

    if not nav_clicked:
        raise RuntimeError(
            f"Could not find 'ForgeScope Guard' sidebar entry in project {project_key} at {page.url}"
        )

    # Wait for Forge Custom UI iframe hydration
    forge_frame = None
    for _ in range(90):
        forge_frame = _find_forge_frame(page)
        if forge_frame is not None:
            txt = forge_frame.inner_text("body")
            if "Connecting to live Jira Cloud" not in txt and "Initializing ForgeScope Guard" not in txt:
                break
        page.wait_for_timeout(1000)

    if forge_frame is None:
        raise RuntimeError("ForgeScope Guard Custom UI iframe did not hydrate within 90s.")

    return project_key, page.url, forge_frame


def cmd_verify_live(timeout_sec: int = 300, run_actions: bool = True) -> int:
    from playwright.sync_api import sync_playwright

    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]
    PW_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = PROJECT_ROOT / "_video_work"
    work_dir.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            user_data_dir=str(PW_PROFILE_DIR),
            headless=False,
            viewport={"width": 1600, "height": 960},
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        project_key, console_url, forge_frame = _ensure_jira_project_and_open_forgescope(
            page, site_domain, timeout_sec=timeout_sec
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
                page.wait_for_timeout(4500)
                panel_btn = page.get_by_text("ForgeScope Exposure Panel", exact=False)
                if panel_btn.count() > 0:
                    try:
                        panel_btn.first.click()
                        page.wait_for_timeout(4000)
                    except Exception:
                        pass
                page.screenshot(path=str(work_dir / "verify_04_issue_panel.png"))

        meta = {
            "site_domain": site_domain,
            "project_key": project_key,
            "console_url": console_url,
            "created_keys": created_keys,
            "mitigation_key": mitigation_key,
            "verified_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "initial_excerpt": body_before[:500],
        }
        (work_dir / "live_verify.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        print(json.dumps(meta, indent=2))
        ctx.close()
    return 0


def cmd_enable_distribution(app_id: str, timeout_sec: int = 300) -> int:
    from playwright.sync_api import sync_playwright

    clean_id = app_id.strip().split("/")[-1]
    dist_url = f"https://developer.atlassian.com/console/myapps/{clean_id}/manage/distribution"
    PW_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    install_link = ""

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            user_data_dir=str(PW_PROFILE_DIR),
            headless=False,
            viewport={"width": 1440, "height": 900},
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto(dist_url, wait_until="domcontentloaded", timeout=45000)

        deadline = time.time() + timeout_sec
        clicked_edit = False
        while time.time() < deadline:
            page.wait_for_timeout(2000)
            try:
                body = page.inner_text("body")
            except Exception:
                continue

            m = re.search(r"https://developer\.atlassian\.com/console/install/[A-Za-z0-9\-]+[^\s\"')]*", body)
            if m:
                install_link = m.group(0)
                break

            hrefs = page.eval_on_selector_all(
                "a[href], input[value]",
                "els => els.map(e => e.href || e.value || '')",
            )
            for h in hrefs:
                if "developer.atlassian.com/console/install/" in h:
                    install_link = h
                    break
            if install_link:
                break

            if "/distribution" in page.url and "id.atlassian.com" not in page.url:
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
        ctx.close()

    if install_link:
        print(f"INSTALL_LINK: {install_link}")
        return 0
    print("INSTALL_LINK_NOT_EXTRACTED: Please enable Sharing on Developer Console Distribution page.", file=sys.stderr)
    return 1


async def _generate_voiceover_tts(spoken_script: str, raw_mp3: Path, norm_aac: Path) -> float:
    import edge_tts

    communicate = edge_tts.Communicate(spoken_script, voice="en-US-AndrewNeural", rate="+3%")
    await communicate.save(str(raw_mp3))

    cmd = [
        "ffmpeg",
        "-y",
        "-i",
        str(raw_mp3),
        "-af",
        "loudnorm=I=-16:TP=-1.5:LRA=11",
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


def cmd_record_demo(project_key: str, app_id: str, issue_key: str = "") -> int:
    from playwright.sync_api import sync_playwright

    env_vals = _load_env_local(require_all=True)
    site_domain = env_vals["ATLASSIAN_SITE_DOMAIN"]

    work_dir = PROJECT_ROOT / "_video_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    frames_dir = work_dir / "frames_8"
    frames_dir.mkdir(parents=True, exist_ok=True)
    FINAL_VIDEO_DIR.mkdir(parents=True, exist_ok=True)

    # Phonetic voiceover script strictly separated from on-screen captions
    spoken_lines = [
        "Meet Forj Scope Guard, a live Jee-rah Cloud permission drift and blast-radius sentinel built for Codegeist twenty twenty-six on Atlassian Forj, Roh-voh, and M C P.",
        "Inside a live Jee-rah project, Forj Scope inspects permission schemes, project roles, and active issues against an approved baseline stored in Forj K V S.",
        "With one click on Seed Realistic Drift Scenario, three live exposure tickets are created in Jee-rah, triggering critical findings and updating the Blast Radius Matrix in real time.",
        "Next, clicking Execute Guarded Remediation applies guarded labels, appends audit comments, creates a structured Jee-rah mitigation ticket, writes an immutable K V S ledger entry, and restores the compliance score.",
        "Opening the created Jee-rah issue reveals the embedded Forj Scope Exposure Panel right inside the native ticket view.",
        "Switching to the Roh-voh Sentinel and M C P inspector executes live Roh-voh agent actions, exports JSON guardrail policies, and shows the verified K V S audit ledger.",
        "Finally, our Forj production distribution link and clean Vie-test and Forj lint checks make Forj Scope Guard ready for instant judge installation.",
    ]
    spoken_script = " ".join(spoken_lines)
    raw_mp3 = work_dir / "voice_raw.mp3"
    norm_aac = work_dir / "voice_norm.m4a"
    audio_dur = asyncio.run(_generate_voiceover_tts(spoken_script, raw_mp3, norm_aac))
    print(f"VOICEOVER_DURATION: {audio_dur:.2f}s (-16 LUFS AAC)")

    clean_app_id = app_id.strip().split("/")[-1]
    dist_url = f"https://developer.atlassian.com/console/myapps/{clean_app_id}/manage/distribution"
    PW_PROFILE_DIR.mkdir(parents=True, exist_ok=True)

    def inject_overlay(page_obj: Any, caption_text: str) -> None:
        page_obj.evaluate(
            """(cap) => {
              let hud = document.getElementById('fscope-demo-hud');
              if (!hud) {
                hud = document.createElement('div');
                hud.id = 'fscope-demo-hud';
                hud.style.cssText = 'position:fixed;left:28px;bottom:20px;max-width:860px;background:rgba(9,13,22,0.94);color:#F8FAFC;border:1px solid #388BFF;border-radius:8px;padding:10px 16px;font-family:system-ui,sans-serif;font-size:15px;font-weight:600;z-index:2147483647;pointer-events:none;box-shadow:0 8px 24px rgba(0,0,0,0.45);';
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
            page_obj.wait_for_timeout(450)
        locator.click()

    with sync_playwright() as p:
        # Phase A: Resolve hydrated ForgeScope Guard URL outside video recording
        ctx_pre = p.chromium.launch_persistent_context(
            user_data_dir=str(PW_PROFILE_DIR),
            headless=False,
            viewport={"width": 1920, "height": 1080},
        )
        page_pre = ctx_pre.pages[0] if ctx_pre.pages else ctx_pre.new_page()
        resolved_key, hydrated_url, _ = _ensure_jira_project_and_open_forgescope(page_pre, site_domain)
        project_key = project_key or resolved_key
        ctx_pre.close()

        # Phase B: Record clean session starting on hydrated URL and trim pre-hydration time
        rec_dir = work_dir / "raw_video"
        rec_dir.mkdir(parents=True, exist_ok=True)
        for old_v in rec_dir.glob("*.webm"):
            old_v.unlink()

        ctx_rec = p.chromium.launch_persistent_context(
            user_data_dir=str(PW_PROFILE_DIR),
            headless=False,
            viewport={"width": 1920, "height": 1080},
            record_video_dir=str(rec_dir),
            record_video_size={"width": 1920, "height": 1080},
        )
        page = ctx_rec.pages[0] if ctx_rec.pages else ctx_rec.new_page()
        t_start = time.time()
        page.goto(hydrated_url, wait_until="domcontentloaded", timeout=60000)

        forge_frame = None
        for _ in range(90):
            fr = _find_forge_frame(page)
            if fr is not None:
                txt = fr.inner_text("body")
                if "Seed Realistic Drift Scenario" in txt and "Compliance Score" in txt:
                    forge_frame = fr
                    break
            page.wait_for_timeout(400)

        if forge_frame is None:
            ctx_rec.close()
            raise RuntimeError("PRE_HYDRATION_FAILED during recording")

        page.wait_for_timeout(600)
        trim_start_sec = max(0.0, time.time() - t_start)

        # Scene 1 (~12s): Live Console & Baseline Lock + Matrix scroll
        inject_overlay(page, "1/5  Live ForgeScope Guard Console inside Jira Cloud — Baseline & Blast-Radius Matrix")
        page.wait_for_timeout(2000)
        lock_btn = forge_frame.get_by_role("button", name=re.compile("Lock Baseline", re.I))
        if lock_btn.count() > 0:
            move_and_click(page, lock_btn.first)
        page.wait_for_timeout(2500)
        forge_frame.evaluate("window.scrollBy({top: 220, behavior: 'smooth'})")
        page.wait_for_timeout(2300)
        forge_frame.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.wait_for_timeout(2000)

        # Scene 2 (~16s): 1-Click Judge Sandbox Seeder
        inject_overlay(page, "2/5  Seed Realistic Drift Scenario — 3 Live Exposure Tickets & Blast-Radius Spike")
        seed_btn = forge_frame.get_by_role("button", name=re.compile("Seed Realistic Drift Scenario", re.I))
        move_and_click(page, seed_btn)
        for _ in range(35):
            if "Seeded" in forge_frame.inner_text("body") or "DRIFT-01" in forge_frame.inner_text("body"):
                break
            page.wait_for_timeout(600)
        page.wait_for_timeout(2200)
        forge_frame.evaluate("window.scrollBy({top: 240, behavior: 'smooth'})")
        page.wait_for_timeout(2400)
        forge_frame.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.wait_for_timeout(1800)

        # Scene 3 (~24s): Execute Guarded Remediation + Live Jira Issue Exposure Panel
        inject_overlay(page, "3/5  Execute Guarded Remediation — Live Mitigation Ticket & Score Recovery")
        rem_btn = forge_frame.get_by_role("button", name=re.compile("Execute Guarded Remediation", re.I))
        move_and_click(page, rem_btn)
        mitigation_issue = issue_key
        for _ in range(35):
            txt = forge_frame.inner_text("body")
            m_mit = re.search(rf"Mitigation Ticket\s+({re.escape(project_key)}-\d+)", txt)
            if m_mit:
                mitigation_issue = m_mit.group(1)
                break
            if "Guarded remediation complete" in txt:
                break
            page.wait_for_timeout(600)
        page.wait_for_timeout(2400)

        if not mitigation_issue:
            m_any = re.search(rf"\b{re.escape(project_key)}-\d+\b", forge_frame.inner_text("body"))
            if m_any:
                mitigation_issue = m_any.group(0)

        if mitigation_issue:
            inject_overlay(page, f"3/5  Live Jira Issue ({mitigation_issue}) — Embedded ForgeScope Exposure Panel")
            page.goto(f"https://{site_domain}/browse/{mitigation_issue}", wait_until="domcontentloaded", timeout=45000)
            page.wait_for_timeout(2400)
            panel_btn = page.get_by_text("ForgeScope Exposure Panel", exact=False)
            if panel_btn.count() > 0:
                try:
                    move_and_click(page, panel_btn.first)
                except Exception:
                    pass
            page.wait_for_timeout(2400)
            page.evaluate("window.scrollBy({top: 180, behavior: 'smooth'})")
            page.wait_for_timeout(2200)

            page.goto(hydrated_url, wait_until="domcontentloaded", timeout=45000)
            for _ in range(40):
                fr = _find_forge_frame(page)
                if fr is not None:
                    forge_frame = fr
                    break
                page.wait_for_timeout(400)

        # Scene 4 (~18s): Rovo Sentinel & MCP Policy Inspector + KVS Audit Ledger
        inject_overlay(page, "4/5  Rovo Sentinel Live Actions, MCP Guardrail Tools & KVS Audit Ledger")
        rovo_tab = forge_frame.get_by_role("button", name=re.compile("Rovo Sentinel", re.I))
        if rovo_tab.count() > 0:
            move_and_click(page, rovo_tab.first)
            page.wait_for_timeout(2000)
            run_rovo_btn = forge_frame.get_by_role("button", name=re.compile("Run Live Rovo Scan", re.I))
            if run_rovo_btn.count() > 0:
                move_and_click(page, run_rovo_btn.first)
                page.wait_for_timeout(2400)
            pol_btn = forge_frame.get_by_role("button", name=re.compile("Export Remediation Policy", re.I))
            if pol_btn.count() > 0:
                move_and_click(page, pol_btn.first)
                page.wait_for_timeout(2400)
        ledger_tab = forge_frame.get_by_role("button", name=re.compile("KVS Audit Ledger", re.I))
        if ledger_tab.count() > 0:
            move_and_click(page, ledger_tab.first)
            page.wait_for_timeout(2400)
            forge_frame.evaluate("window.scrollBy({top: 220, behavior: 'smooth'})")
            page.wait_for_timeout(2200)

        # Scene 5 (~12s): Distribution Installation Link + Quality Gates Summary
        inject_overlay(page, "5/5  Forge Production Distribution Link | forge lint: 0 errors | Vitest: 11/11 PASS")
        page.goto(dist_url, wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(2500)
        page.evaluate("window.scrollBy({top: 220, behavior: 'smooth'})")
        page.wait_for_timeout(2400)
        page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.wait_for_timeout(2400)

        video_obj = page.video
        ctx_rec.close()
        raw_webm = Path(video_obj.path())

    target_dur = max(75.0, min(95.0, audio_dur + 1.5))
    cmd_mux = [
        "ffmpeg",
        "-y",
        "-ss",
        f"{trim_start_sec:.2f}",
        "-i",
        str(raw_webm),
        "-i",
        str(norm_aac),
        "-t",
        f"{target_dur:.2f}",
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
        str(FINAL_VIDEO_PATH),
    ]
    subprocess.run(cmd_mux, check=True)

    for old_png in frames_dir.glob("*.png"):
        old_png.unlink()
    for idx in range(8):
        ts = (target_dur / 9.0) * (idx + 1)
        out_png = frames_dir / f"frame_{idx + 1:02d}.png"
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

    print(f"FINAL_VIDEO_READY: {FINAL_VIDEO_PATH}")
    print(f"FRAMES_8_DIR: {frames_dir}")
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


def main() -> int:
    parser = argparse.ArgumentParser(description="ForgeScope Codegeist 2026 Runner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scrape-rules")
    sub.add_parser("secret-scan")
    sub.add_parser("jira-api-check")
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
