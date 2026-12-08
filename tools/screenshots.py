"""Capture README screenshots from the local Splunk web UI with Playwright + the installed Edge.

Usage: python tools/screenshots.py
Logs in with the generated admin password (lab-secrets/splunk-admin.txt, never printed) and
saves PNGs to docs/screenshots/.
"""
import pathlib
import urllib.parse
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)
WEB = "http://127.0.0.1:8000"


def search_url(spl, earliest="-24h"):
    return f"{WEB}/en-US/app/siem_lab/search?" + urllib.parse.urlencode(
        {"q": "search " + spl if not spl.startswith("|") else spl, "earliest": earliest, "latest": "now", "display.page.search.mode": "smart"})


SHOTS = [
    ("01-soc-overview.png", f"{WEB}/en-US/app/siem_lab/soc_overview", 1600, 2300, 20000),
    ("02-detections-fired.png", search_url(
        'index=lab_alerts | stats count as hits latest(_time) as last_fired by detection_id detection mitre_technique mitre_tactic severity '
        '| convert ctime(last_fired) | sort detection_id'), 1600, 900, 9000),
    ("03-bruteforce-then-success.png", search_url(
        'index=wineventlog (EventCode=4625 OR EventCode=4624 OR EventCode=4740) TargetUserName=labuser '
        '| eval outcome=case(EventCode=4625,"FAILED logon",EventCode=4624,"SUCCESS logon",EventCode=4740,"ACCOUNT LOCKED") '
        '| table _time outcome TargetUserName LogonType SubStatus ProcessName | sort _time', "-60m"), 1600, 1100, 9000),
    ("04-encoded-powershell.png", search_url(
        'index=sysmon EventCode=1 Image="*\\\\powershell.exe" | regex CommandLine="(?i)\\s[-/]e(c|n|nc|ncodedcommand)?\\s+[A-Za-z0-9+/=]{16,}" '
        '| table _time User ParentImage CommandLine', "-60m"), 1600, 800, 9000),
    ("05-scriptblock-4104.png", search_url(
        'index=powershell EventCode=4104 ScriptBlockText="*Net.WebClient*" ScriptBlockText="*FromBase64String*" '
        '| table _time ScriptBlockText Path', "-60m"), 1600, 800, 9000),
    ("06-sysmon-event-mix.png", search_url('index=sysmon | stats count by EventCode event_name | sort - count'), 1600, 900, 9000),
    ("07-scheduled-alerts.png", f"{WEB}/en-US/app/siem_lab/alerts", 1600, 1100, 9000),
]


def main():
    pw = (ROOT / "lab-secrets" / "splunk-admin.txt").read_text().strip()
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge", headless=True)
        ctx = b.new_context(viewport={"width": 1600, "height": 1000}, device_scale_factor=2, locale="en-US")
        page = ctx.new_page()
        page.goto(f"{WEB}/en-US/account/login")
        page.fill("input[name=username]", "admin")
        page.fill("input[name=password]", pw)
        page.keyboard.press("Enter")
        page.wait_for_load_state("domcontentloaded"); page.wait_for_timeout(3000)
        for name, url, w, h, wait in SHOTS:
            page.set_viewport_size({"width": w, "height": h})
            page.goto(url)
            page.wait_for_load_state("domcontentloaded"); page.wait_for_timeout(3000)
            page.wait_for_timeout(wait)
            for sel in ["button:has-text('Got it')", "button:has-text('Skip')", "button:has-text('Close')", "[aria-label='Close']"]:
                try:
                    if page.locator(sel).first.is_visible(timeout=500):
                        page.locator(sel).first.click()
                except Exception:
                    pass
            page.screenshot(path=str(OUT / name), full_page=False)
            print("saved", name)
        b.close()


if __name__ == "__main__":
    main()
