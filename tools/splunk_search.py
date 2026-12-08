"""Run a Splunk search over the REST API and print the results as a table.

Usage:  python tools/splunk_search.py "index=sysmon | stats count by EventCode" [-e -24h]
Reads the admin password from lab-secrets/splunk-admin.txt (never printed).
"""
import argparse, base64, json, pathlib, ssl, sys, urllib.parse, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = "https://127.0.0.1:8089"


def call(path, data=None, method=None):
    pw = (ROOT / "lab-secrets" / "splunk-admin.txt").read_text().strip()
    auth = base64.b64encode(f"admin:{pw}".encode()).decode()
    body = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, data=body, method=method, headers={"Authorization": "Basic " + auth})
    ctx = ssl._create_unverified_context()  # Splunk's default self-signed cert on localhost
    with urllib.request.urlopen(req, context=ctx, timeout=300) as r:
        return r.read().decode("utf-8", "replace")


def search(spl, earliest="-24h", latest="now", app="siem_lab"):
    if not spl.lstrip().startswith(("|", "search ")):
        spl = "search " + spl
    out = call(f"/servicesNS/admin/{app}/search/jobs/export",
               {"search": spl, "earliest_time": earliest, "latest_time": latest, "output_mode": "json"})
    rows = []
    for line in out.splitlines():
        if line.strip():
            obj = json.loads(line)
            if obj.get("result"):
                rows.append(obj["result"])
            elif obj.get("messages"):
                for m in obj["messages"]:
                    print(f"[{m.get('type')}] {m.get('text')}", file=sys.stderr)
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("spl")
    ap.add_argument("-e", "--earliest", default="-24h")
    ap.add_argument("-n", "--max", type=int, default=40)
    ap.add_argument("-w", "--width", type=int, default=60)
    a = ap.parse_args()
    rows = search(a.spl, a.earliest)
    cols = []
    for r in rows:
        for k in r:
            if k not in cols and (not k.startswith("_") or k in ("_time", "_raw")):
                cols.append(k)
    print(f"{len(rows)} rows")
    for r in rows[: a.max]:
        print(" | ".join(f"{c}={str(r.get(c, ''))[: a.width]}" for c in cols if c in r))
