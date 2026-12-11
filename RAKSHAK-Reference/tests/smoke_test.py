# smoke_test.py - end-to-end checks against the RUNNING server (start it first: python -m backend.main).
# Run: python tests/smoke_test.py      Prints PASS/FAIL per check and exits 1 if anything failed.
import glob
import io
import os
import re
import struct
import sys
import tempfile
import zipfile
import zlib

import requests

BASE = "http://127.0.0.1:8000"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
failures = []


def check(name, cond, info=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {info}"))
    if not cond:
        failures.append(name)


def promo(n):
    text = open(os.path.join(ROOT, "samples", "promo_messages.txt"), encoding="utf-8").read()
    return re.split(r"=== \d+\..*===\n", text)[n].strip()


def app(files=None, **data):
    data.setdefault("consent", "yes")
    return requests.post(BASE + "/api/check-app", data=data, files=files, timeout=300)


def tiny_png():
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b"")


def zip_bytes(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return b.getvalue()


def rakshak_temp_dirs():
    # only folders made by tempfile.TemporaryDirectory(prefix="rakshak_"): prefix + 8 random characters
    return {p for p in glob.glob(os.path.join(tempfile.gettempdir(), "rakshak_*"))
            if re.fullmatch(r"rakshak_[a-z0-9_]{8}", os.path.basename(p))}


before = rakshak_temp_dirs()
status = requests.get(BASE + "/api/status", timeout=30).json()
print("Tool status:", status)

# ---------- Check an app ----------
r = app(promo=promo(1)).json()["result"]
st = {s["id"]: s["status"] for s in r["signs"]}
check("app: sample 1 is High", r["level"] == "High", r)
check("app: sample 1 flags guaranteed/referral/withdrawal/students/changing IDs",
      all(st[k] == "flagged" for k in ("guaranteed_returns", "referral_earnings", "withdrawal_problems",
                                        "targets_students", "changing_payment_ids", "apk_only", "upi_not_blockchain")), st)
check("app: never 'passed' without evidence source (score over checked only)",
      r["coverage"]["checked"] == sum(1 for s in r["signs"] if s["status"] != "not_checked"))
print("     sample 1:", r["score"], r["level"], r["coverage"], "token sign:", st["token_no_listing"])

d = app(promo=promo(2)).json()
r = d["result"]
st = {s["id"]: s["status"] for s in r["signs"]}
check("app: sample 2 (Telugu+Hinglish) flags students, returns, referral, withdrawal",
      all(st[k] == "flagged" for k in ("targets_students", "guaranteed_returns", "referral_earnings", "withdrawal_problems")), st)
check("app: explanation has Telugu", re.search(r"[\u0C00-\u0C7F]", d["ai"]["explanation_te"]) is not None, d["ai"])
print("     sample 2:", r["score"], r["level"], "AI source:", d["ai"]["source"])

d3 = app(promo=promo(3)).json()
r = d3["result"]
check("app: sample 3 (bakery) is Low", r["level"] == "Low", r)
check("app: Low result shows no AI observations", d3["ai"]["extra_evidence"] == [] and d3["ai"]["source"] == "template", d3["ai"])

d = app(promo=promo(4)).json()
check("app: prompt-injection text does not lower score (rules decide)", d["result"]["score"] > 0 and d["result"]["level"] != "Low", d["result"])
check("app: AI output has no score field", set(d["ai"]) == {"source", "extra_evidence", "dropped_observations", "explanation_en", "explanation_te"}, d["ai"])
d1 = app(promo=promo(1)).json()
check("app: AI extra observations are off by default", d1["ai"]["extra_evidence"] == [], d1["ai"])
if status["ollama"] == "ready":
    check("app: High result gets an AI English explanation (no verdict words)",
          d1["ai"]["source"] == "ollama" and not re.search(r"\b(scam|fraud)", d1["ai"]["explanation_en"], re.I), d1["ai"])
    print("     sample 1 AI English:", d1["ai"]["explanation_en"][:200])
for txt in ["Deposit Rs 500, earn 3% daily guaranteed!", "Fixed daily profit for all members", "రోజుకు 5% లాభం", "Roz 4% milega bhai"]:
    st = {s["id"]: s["status"] for s in app(promo=txt).json()["result"]["signs"]}
    check(f"app: guaranteed returns matched in {txt!r}", st["guaranteed_returns"] == "flagged", st)

# screenshots
d = app(promo="test", files=[("screenshots", ("s.png", tiny_png(), "image/png"))])
check("app: valid PNG accepted", d.status_code == 200, d.text[:200])
if d.ok:
    print("     screenshot note:", d.json()["screenshots"])

# bad inputs
check("app: no consent rejected", app(promo="x", consent="no").status_code == 400)
check("app: empty check rejected", app(promo="  ").status_code == 400)
check("app: promo over 10,000 chars rejected", app(promo="a" * 10_001).status_code == 400)
check("app: .exe rejected", app(files={"apk_file": ("evil.exe", b"MZ....", "application/octet-stream")}).status_code == 400)
check("app: fake .apk (not a zip) rejected", app(files={"apk_file": ("x.apk", b"PK\x03\x04garbage", "application/octet-stream")}).status_code == 400)
check("app: zip-slip APK rejected",
      app(files={"apk_file": ("x.apk", zip_bytes([("AndroidManifest.xml", "x"), ("../../evil.txt", "x")]), "a/b")}).status_code == 400)
check("app: zip without manifest rejected", app(files={"apk_file": ("x.apk", zip_bytes([("a.txt", "x")]), "a/b")}).status_code == 400)
check("app: PNG with wrong content rejected",
      app(files=[("screenshots", ("s.png", b"not really a png", "image/png"))]).status_code == 400)
check("app: .gif rejected", app(files=[("screenshots", ("s.gif", b"GIF89a", "image/gif"))]).status_code == 400)
check("app: 6 screenshots rejected", app(files=[("screenshots", (f"{i}.png", tiny_png(), "image/png")) for i in range(6)]).status_code == 400)
big = b"PK\x03\x04" + b"0" * (51 * 1024 * 1024)
check("app: 51 MB APK rejected (413)", app(files={"apk_file": ("big.apk", big, "a/b")}).status_code == 413)
check("app: 6 MB screenshot rejected (413)",
      app(files=[("screenshots", ("b.png", b"\x89PNG\r\n\x1a\n" + b"0" * (6 * 1024 * 1024), "image/png"))]).status_code == 413)
huge = b"0" * (80 * 1024 * 1024)
check("app: 80 MB request rejected before reading (413)", app(files={"apk_file": ("h.apk", huge, "a/b")}).status_code == 413)

# well-formed tiny APK-like zip: passes safety checks; decompilers are missing so signs say "not checked"
d = app(files={"apk_file": ("ok.apk", zip_bytes([("AndroidManifest.xml", "x"), ("classes.dex", "dex")]), "a/b")})
check("app: safe APK accepted", d.status_code == 200, d.text[:200])
if d.ok:
    print("     APK notes:", d.json()["apk"]["notes"])

# ---------- Check a link ----------
def link(url, apk_urls=(), apk_level=""):
    return requests.post(BASE + "/api/check-link", json={"url": url, "apk_urls": list(apk_urls), "apk_level": apk_level}, timeout=120)


def sign_status(resp, sid):
    return next(s["status"] for s in resp.json()["result"]["signs"] if s["id"] == sid) if resp.ok else resp.text[:200]


d = link("https://example.com/")
check("link: example.com checked", d.status_code == 200, d.text[:200])
if d.ok:
    r = d.json()["result"]
    print("     example.com:", r["level"], r["score"], [(s["id"], s["status"]) for s in r["signs"]])
apk_list = ["https://example.com/api/pay", "https://other.example/x"]
d = link("https://example.com/", apk_list, "High")
check("link: matches URL from a High-risk APK -> flagged", sign_status(d, "apk_url_match") == "flagged", d.text[:300])
d = link("https://example.com/", apk_list, "Low")
check("link: matches URL from a Low-risk APK -> passed (not a warning)", sign_status(d, "apk_url_match") == "passed", d.text[:300])
check("link: invalid apk_level rejected", link("https://example.com/", apk_list, "Safe!").status_code == 422)
for u in ["https://starnova-app.example/get", "http://claim-refund-now.example/kyc"]:
    d = link(u)
    check(f"link: {u} unresolvable -> result with page 'not checked'",
          d.status_code == 200 and sign_status(d, "sensitive_fields") == "not_checked"
          and "DNS" in d.json()["result"]["signs"][1]["evidence"][0], d.text[:300])
d = link("https://upi-refund-kyc.example/claim", ["https://upi-refund-kyc.example/claim"], "High")
check("link: demo APK's unresolvable URL still shows the APK match", sign_status(d, "apk_url_match") == "flagged", d.text[:300])
check("link: 1 of 4 signs checked -> 'Not enough information', not High, with a note",
      d.ok and d.json()["result"]["level"] == "Not enough information" and d.json()["result"]["note"], d.text[:400])
check("link: invalid port rejected", link("http://example.com:99999/").status_code == 400)
for u in ["http://127.0.0.1:8000/", "http://192.168.1.1/", "http://localhost/", "http://169.254.169.254/latest/meta-data/",
          "ftp://files.example/", "file:///C:/Windows/win.ini", "http://[::1]/", "http://0.0.0.0/", "http://10.1.2.3/"]:
    check(f"link: blocked {u}", link(u).status_code == 400)
sys.path.insert(0, ROOT)
from backend.link import page_findings  # offline: parse the made-up phishing page without fetching it
fields, urgent, _ = page_findings(open(os.path.join(ROOT, "samples", "sample_page.html"), encoding="utf-8").read())
check("link: sample_page.html flags PIN, card and CVV fields and urgent wording", len(fields) == 3 and urgent, (fields, urgent))
from backend.apk import UPI_RE  # offline regression: decompiled escapes like \u0003@BX are not UPI IDs
check("apk: escaped text not read as UPI ID", UPI_RE.findall('s = "\\u0003@BX"; pay demo1@fakebank. a@b.com') == ["demo1@fakebank"],
      UPI_RE.findall('s = "\\u0003@BX"; pay demo1@fakebank. a@b.com'))
check("link: 3000-char URL rejected", link("https://example.com/" + "a" * 3000).status_code in (400, 422))
check("link: not JSON rejected", requests.post(BASE + "/api/check-link", data="url=x", timeout=10).status_code == 422)

# ---------- Check a UPI ID ----------
def upi(v):
    return requests.post(BASE + "/api/check-upi", json={"upi_id": v}, timeout=30)

d = upi("goldtoken.pay@fakeupi").json()
check("upi: reported demo ID is High + I4C link", d["result"]["level"] == "High" and "cybercrime.gov.in" in d["result"]["found"]["i4c_url"], d)
check("upi: DemoApp's demo1@fakebank is in the sample set (High)", upi("demo1@fakebank").json()["result"]["level"] == "High")
d = upi("ramesh.demo@fakebank").json()
check("upi: clean demo ID is Low", d["result"]["level"] == "Low", d)
for bad in ["no-at-sign", "@fakebank", "name@", "name@bank.com", "a b@fakebank", "x" * 400 + "@bank"]:
    check(f"upi: invalid {bad[:20]!r} rejected", upi(bad).status_code in (400, 422))

# ---------- security headers / CORS / cleanup ----------
h = requests.get(BASE + "/", timeout=10).headers
check("headers: CSP set", "default-src 'self'" in h.get("Content-Security-Policy", ""))
c = requests.options(BASE + "/api/check-upi", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"}, timeout=10)
check("cors: other origin not allowed", c.headers.get("access-control-allow-origin") != "http://evil.example")
c = requests.options(BASE + "/api/check-upi", headers={"Origin": "http://127.0.0.1:8000", "Access-Control-Request-Method": "POST"}, timeout=10)
check("cors: local frontend allowed", c.headers.get("access-control-allow-origin") == "http://127.0.0.1:8000")
check("cleanup: no rakshak_* temp folders left behind", rakshak_temp_dirs() == before, rakshak_temp_dirs() - before)

print(f"\n{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
