"""Live demo on the user's screen: opens Splunk in a visible Edge window, runs the attack simulation
in a visible PowerShell window, and saves real screen captures to docs/rapport/captures/.
"""
import datetime as dt
import pathlib
import subprocess
import time
import urllib.parse

from PIL import ImageGrab
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAP = ROOT / "docs" / "rapport" / "captures"
CAP.mkdir(parents=True, exist_ok=True)
WEB = "http://127.0.0.1:8000"
LOG = CAP / "demo.log"


def log(msg):
    line = f"[{dt.datetime.now():%H:%M:%S}] {msg}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def grab(name):
    ImageGrab.grab(all_screens=False).save(CAP / name)
    log(f"capture {name}")


def search_url(spl, earliest="-60m"):
    return f"{WEB}/fr-FR/app/siem_lab/search?" + urllib.parse.urlencode(
        {"q": spl if spl.startswith("|") else "search " + spl, "earliest": earliest, "latest": "now"})


def show(page, url, wait=10):
    page.goto(url)
    page.wait_for_load_state("domcontentloaded")
    page.wait_for_timeout(wait * 1000)
    for sel in ["button:has-text('Got it')", "button:has-text('Compris')", "[aria-label='Close']", "[aria-label='Fermer']"]:
        try:
            loc = page.locator(sel).first
            if loc.is_visible(timeout=300):
                loc.click()
        except Exception:
            pass


def main():
    pw = (ROOT / "lab-secrets" / "splunk-admin.txt").read_text().strip()
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge", headless=False, args=["--start-maximized"])
        ctx = b.new_context(no_viewport=True, locale="fr-FR")
        page = ctx.new_page()
        page.goto(f"{WEB}/fr-FR/account/login")
        page.fill("input[name=username]", "admin")
        page.fill("input[name=password]", pw)
        page.keyboard.press("Enter")
        page.wait_for_timeout(5000)

        show(page, f"{WEB}/fr-FR/app/siem_lab/soc_overview?form.t.earliest=-60m&form.t.latest=now", 15)
        grab("01-dashboard-avant-attaque.png")
        show(page, search_url("index IN (sysmon, wineventlog, powershell) | stats count by index sourcetype", "-24h"), 10)
        grab("02-ingestion-index.png")
        show(page, search_url("index=sysmon | stats count by EventCode event_name | sort - count", "-24h"), 10)
        grab("03-telemetrie-sysmon.png")

        start = time.time()
        log("simulation start")
        sim = ROOT / "simulation" / "simulate-attacks.ps1"
        subprocess.Popen(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                          f"$Host.UI.RawUI.WindowTitle='SIMULATION D ATTAQUES - SIEM LAB'; & '{sim}'; "
                          "Write-Host ''; Write-Host 'Simulation terminee - fermeture dans 20 s' -ForegroundColor Yellow; Start-Sleep 20"],
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
        time.sleep(30)
        grab("04-simulation-powershell.png")
        time.sleep(15)

        show(page, search_url('index=wineventlog (EventCode=4625 OR EventCode=4624 OR EventCode=4740) TargetUserName=labuser '
                              '| eval resultat=case(EventCode=4625,"ECHEC connexion",EventCode=4624,"CONNEXION REUSSIE",EventCode=4740,"COMPTE VERROUILLE") '
                              '| table _time resultat TargetUserName LogonType SubStatus | sort _time', "-10m"), 12)
        grab("05-brute-force-evenements.png")
        show(page, search_url('index=sysmon EventCode=1 Image="*\\\\powershell.exe" CommandLine="*-EncodedCommand*" '
                              '| table _time User ParentImage CommandLine', "-10m"), 12)
        grab("06-powershell-encode.png")
        show(page, search_url('index=powershell EventCode=4104 ScriptBlockText="*Net.WebClient*" | table _time ScriptBlockText', "-10m"), 12)
        grab("07-script-block-4104.png")
        show(page, search_url('index=sysmon (EventCode=13 TargetObject="*CurrentVersion\\\\Run*") OR (EventCode=1 Image="*\\\\schtasks.exe") '
                              '| table _time EventCode event_name Image TargetObject CommandLine', "-10m"), 12)
        grab("08-persistance.png")

        # wait for the next scheduled run (every 5 min) to write the alerts
        now = dt.datetime.now()
        nxt = (now + dt.timedelta(minutes=5 - now.minute % 5)).replace(second=40, microsecond=0)
        wait = max(0, (nxt - dt.datetime.now()).total_seconds())
        log(f"waiting {int(wait)} s for the scheduled detections")
        time.sleep(wait)
        show(page, search_url('index=lab_alerts earliest=-15m | stats count as declenchements latest(_time) as dernier by detection_id detection '
                              'mitre_technique mitre_tactic severity | convert ctime(dernier) | sort detection_id', "-15m"), 12)
        grab("09-detections-declenchees.png")
        show(page, f"{WEB}/fr-FR/app/siem_lab/soc_overview?form.t.earliest=-60m&form.t.latest=now", 20)
        grab("10-dashboard-apres-attaque.png")
        page.mouse.wheel(0, 900)
        page.wait_for_timeout(3000)
        grab("11-dashboard-detail.png")
        show(page, f"{WEB}/fr-FR/app/siem_lab/alerts", 8)
        grab("12-alertes-planifiees.png")
        log(f"done in {int(time.time() - start)} s")
        page.wait_for_timeout(5000)
        b.close()


if __name__ == "__main__":
    main()
