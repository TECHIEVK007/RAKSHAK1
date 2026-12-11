# signs.py - turns extracted facts into warning signs and a 0-100 score.
# Each sign is "flagged", "passed" or "not_checked". A sign we could not check is NEVER "passed",
# and it is left out of the score (the score is rescaled over checked signs only).
import json
import os
import re

import requests

from .apk import TXHASH_RE, UPI_RE, WALLET_RE

RULES = json.load(open(os.path.join(os.path.dirname(__file__), "rules.json"), encoding="utf-8"))

TOKEN_RE = re.compile(r"\b([A-Z][A-Za-z0-9]{1,15})\s+(?:token|coin)\b", re.I)          # promo/screenshot text
# App text is full of library strings ("refresh token"), so there the name must start with a capital letter.
APP_TOKEN_RE = re.compile(r"\b([A-Z][A-Za-z0-9]{1,15})\s+(?:[Tt]oken|[Cc]oin|TOKEN|COIN)\b")
IGNORE_TOKENS = {w.lower() for w in RULES["token_name_ignore"]}
# demo list of "reported" UPI IDs, shared by the UPI tab and the app tab
SAMPLE_UPI = {u.lower() for u in json.load(open(os.path.join(os.path.dirname(__file__), "..", "samples", "upi_ids.json"),
                                                encoding="utf-8"))["reported_demo_ids"]}


def all_keywords(kw):
    return [k.lower() for lang in ("en", "te", "hi") for k in kw.get(lang, [])]


def find_patterns(text, patterns, limit=3):
    """Like find_keywords, for the regular expressions in rules.json (e.g. '3% daily')."""
    hits = []
    for p in (p for lang in ("en", "te", "hi") for p in patterns.get(lang, [])):
        m = re.search(p, text, re.I)
        if m:
            hits.append(f'"{m.group(0)}" found: …{text[max(0, m.start() - 40): m.end() + 40].strip()}…')
            if len(hits) >= limit:
                break
    return hits


def token_names(user_text, app_text):
    """Token/coin names from the promo/screenshots and from the app's own text: [(name, where)]."""
    found = {}
    for regex, text, where in ((TOKEN_RE, user_text, "promo/screenshot"), (APP_TOKEN_RE, app_text, "app text")):
        for t in regex.findall(text):
            if t.lower() not in IGNORE_TOKENS:
                found.setdefault(t.lower(), (t, where))
    return list(found.values())[:3]


def find_keywords(text, keywords, limit=3):
    """Return short evidence snippets for keywords found in text."""
    low, hits = text.lower(), []
    for k in keywords:
        i = low.find(k)
        if i >= 0:
            hits.append(f'"{k}" found: …{text[max(0, i - 40): i + len(k) + 40].strip()}…')
            if len(hits) >= limit:
                break
    return hits


def sign(status, evidence):
    return {"status": status, "evidence": evidence}


MIN_COVERAGE_FOR_HIGH = 50  # percent of signs that must be checked before "High" can be shown


def level_for(score):
    if score is None:
        return "Not enough information"
    lv = RULES["levels"]
    return "Low" if score <= lv["low_max"] else "Medium" if score <= lv["medium_max"] else "High"


def score(defs, results):
    """Weighted score over checked signs only, plus coverage. Returns a result dict."""
    checked = [d for d in defs if results[d["id"]]["status"] != "not_checked"]
    total = sum(d["weight"] for d in checked)
    flagged = sum(d["weight"] for d in checked if results[d["id"]]["status"] == "flagged")
    value = round(100 * flagged / total) if total else None
    percent = round(100 * len(checked) / len(defs))
    level, note = level_for(value), None
    if percent < MIN_COVERAGE_FOR_HIGH and level == "High":
        # a High from one or two signs would overstate the evidence
        level = "Not enough information"
        note = (f"Only {len(checked)} of {len(defs)} signs could be checked, so Rakshak cannot give a High rating. "
                "More checks were not possible (for example the website could not be reached, or no app or "
                "screenshot was given). The warning signs that were found are listed below.")
    return {
        "score": value,
        "level": level,
        "note": note,
        "low_coverage": percent < MIN_COVERAGE_FOR_HIGH,
        "coverage": {"checked": len(checked), "total": len(defs), "percent": percent},
        "signs": [{"id": d["id"], "title": d["title"], "weight": d["weight"], **results[d["id"]]} for d in defs],
    }


def play_store_lookup(package):
    """True = listed, False = not listed, None = could not check (network error etc.)."""
    try:
        from google_play_scraper import app
        from google_play_scraper.exceptions import NotFoundError
        try:
            app(package, timeout=10)
            return True
        except NotFoundError:
            return False
    except Exception:  # network problems, library changes: treat as not checked
        return None


def coingecko_listed(token):
    """True = token found on CoinGecko, False = not found, None = could not check."""
    try:
        r = requests.get("https://api.coingecko.com/api/v3/search", params={"query": token}, timeout=10)
        r.raise_for_status()
        t = token.lower()
        return any(c.get("symbol", "").lower() == t or c.get("name", "").lower() == t
                   for c in r.json().get("coins", []))
    except (requests.RequestException, ValueError):
        return None


def app_signs(promo, ocr_text, apk_facts, online=True):
    """Score the 9 app warning signs. apk_facts is None when no APK was uploaded."""
    defs = {d["id"]: d for d in RULES["app_signs"]}
    kw = {i: all_keywords(d.get("keywords", {})) for i, d in defs.items()}
    user_text = "\n".join(t for t in (promo, ocr_text) if t)               # what the user was shown
    app_text = apk_facts["app_strings"] if apk_facts else ""              # text inside the app
    text = user_text + "\n" + app_text
    have_text = bool(text.strip())
    R = {}

    def keyword_sign(sid):
        if not have_text:
            return sign("not_checked", ["No promo message, readable screenshot or app text to check."])
        hits = (find_keywords(text, kw[sid]) + find_patterns(text, defs[sid].get("patterns", {})))[:4]
        return sign("flagged", hits) if hits else sign("passed", ["No matching wording found in the text provided."])

    for sid in ("guaranteed_returns", "referral_earnings", "withdrawal_problems", "targets_students"):
        R[sid] = keyword_sign(sid)

    # 1. APK only: Play Store lookup of the package name, plus "download the APK" wording
    hits = find_keywords(text, kw["apk_only"]) if have_text else []
    pkg = apk_facts.get("package") if apk_facts else None
    listed = play_store_lookup(pkg) if (pkg and online) else None
    if listed is False:
        R["apk_only"] = sign("flagged", [f"Package {pkg} was not found on Google Play."] + hits)
    elif hits:
        R["apk_only"] = sign("flagged", hits)
    elif listed:
        R["apk_only"] = sign("passed", [f"Package {pkg} is listed on Google Play."])
    else:
        R["apk_only"] = sign("not_checked", ["No package name could be read (APK decompiler missing or no APK) "
                                             "and no 'download APK' wording found."])

    # crypto facts shared by signs 2, 3 and 4
    named = token_names(user_text, app_text)
    tokens = [t for t, _ in named]
    crypto_hits = find_keywords(text, all_keywords(RULES["crypto_keywords"])) if have_text else []
    crypto_hits += [f'Named token/coin: "{t}" (in {where})' for t, where in named]  # a named token is a crypto claim too
    upi_ids = set(UPI_RE.findall(text)) | set(apk_facts["upi_ids"] if apk_facts else [])
    wallets = set(WALLET_RE.findall(text)) | set(apk_facts["wallets"] if apk_facts else [])
    hashes = len(TXHASH_RE.findall(text))  # user-facing text only: code is full of 64-hex constants that are not transactions
    upi_code = [p["pattern"] for p in (apk_facts or {}).get("payment_code", []) if p["pattern"].startswith(("upi", "phonepe", "paytm", "gpay", "tez"))]

    # 2. UPI instead of blockchain
    if not have_text and not upi_code:
        R["upi_not_blockchain"] = sign("not_checked", ["Nothing to check."])
    elif not crypto_hits:
        R["upi_not_blockchain"] = sign("passed", ["No crypto or token claims found."])
    else:
        upi_ev = find_keywords(text, kw["upi_not_blockchain"]) + [f"UPI ID: {u}" for u in sorted(upi_ids)[:3]] \
            + [f"UPI payment code in app: {p}" for p in upi_code[:3]]
        R["upi_not_blockchain"] = sign("flagged", crypto_hits[:1] + upi_ev) if upi_ev else \
            sign("passed", crypto_hits[:1] + ["Crypto claims, but no UPI collection found."])

    # 3. No transaction hashes
    if not have_text:
        R["no_tx_hashes"] = sign("not_checked", ["Nothing to check."])
    elif not crypto_hits:
        R["no_tx_hashes"] = sign("passed", ["No crypto claims, so transaction hashes are not expected."])
    elif hashes:
        R["no_tx_hashes"] = sign("passed", [f"{hashes} transaction-hash-like value(s) found."])
    else:
        R["no_tx_hashes"] = sign("flagged", crypto_hits[:1] + ["Crypto claims but no transaction hash given to verify."])

    # 4. Token with no market listing (CoinGecko)
    if not tokens:
        R["token_no_listing"] = sign("not_checked", ["No token or coin name found to look up."])
    elif not online:
        R["token_no_listing"] = sign("not_checked", ["Online lookups are off."])
    else:
        res = {t: coingecko_listed(t) for t in tokens}
        if any(v is False for v in res.values()):
            R["token_no_listing"] = sign("flagged", [f'"{t}" not found on CoinGecko.' for t, v in res.items() if v is False])
        elif all(v is True for v in res.values()):
            R["token_no_listing"] = sign("passed", [f'"{t}" is listed on CoinGecko.' for t in res])
        else:
            R["token_no_listing"] = sign("not_checked", ["CoinGecko could not be reached."])

    # 9. Changing payment IDs / wallets
    ids = sorted(upi_ids | wallets)
    change_hits = find_keywords(text, kw["changing_payment_ids"]) if have_text else []
    reported = sorted({u for u in UPI_RE.findall(user_text) if u.lower() in SAMPLE_UPI})  # IDs the user was shown
    change_hits += [f"{u} is in Rakshak's demo list of reported IDs." for u in reported[:3]]
    if len(ids) >= 2 or change_hits:
        R["changing_payment_ids"] = sign("flagged", ([f"{len(ids)} different payment IDs/wallets: " + ", ".join(ids[:5])] if len(ids) >= 2 else []) + change_hits)
    elif ids:
        R["changing_payment_ids"] = sign("passed", ["Only one payment ID found."])
    else:
        R["changing_payment_ids"] = sign("not_checked", ["No UPI IDs or wallet addresses found."])

    result = score(RULES["app_signs"], R)
    result["found"] = {"upi_ids": sorted(upi_ids)[:20], "wallets": sorted(wallets)[:20], "tokens": tokens}
    return result


if __name__ == "__main__":
    # quick self-check: run `python -m backend.signs`
    r = app_signs("Guaranteed return 5% daily! Refer and earn. Pay to raju@fakebank or ravi@fakepay.", "", None, online=False)
    st = {s["id"]: s["status"] for s in r["signs"]}
    assert st["guaranteed_returns"] == "flagged" and st["referral_earnings"] == "flagged", st
    assert st["changing_payment_ids"] == "flagged" and st["apk_only"] == "not_checked", st
    assert st["token_no_listing"] == "not_checked", st
    assert r["coverage"]["checked"] == 7 and r["level"] == "Medium", r
    g = RULES["app_signs"][[d["id"] for d in RULES["app_signs"]].index("guaranteed_returns")]["patterns"]
    for txt in ["Deposit ₹500, earn 3%% daily guaranteed", "get 2.5% per day", "రోజుకు 5% లాభం", "roz 4% milega"]:
        assert find_patterns(txt, g), txt
    assert not find_patterns("Battery at 30%. Daily backup is on.", g)
    for txt in ["Invest Rs 1000, get Rs 5000 in 7 days!", "₹500 → ₹2500", "5x in a week", "10x returns",
                "₹1000 పెట్టండి, 7 రోజుల్లో ₹5000 పొందండి", "5 రెట్లు లాభం", "Rs 1000 lagao Rs 5000 7 din mein"]:
        assert find_patterns(txt, g), txt
    for txt in ["Recharge Rs 299, valid for 28 days", "Pay Rs 500 now, get Rs 50 cashback", "1x speed", "hours 5000"]:
        assert not find_patterns(txt, g), txt
    rep = {s["id"]: s for s in app_signs("Pay to demo2@fakebank", "", None, online=False)["signs"]}["changing_payment_ids"]
    assert rep["status"] == "flagged" and "demo2@fakebank" in rep["evidence"][0], rep
    assert token_names("", 'QCN token balance; refresh token; Access Token') == [("QCN", "app text")]
    assert token_names("join starnova token", "") == [("starnova", "promo/screenshot")]
    empty = app_signs("", "", None, online=False)
    assert empty["score"] is None and all(s["status"] != "passed" for s in empty["signs"]), empty
    defs4 = [{"id": i, "title": i, "weight": 25} for i in "abcd"]
    one = score(defs4, {"a": sign("flagged", ["x"]), "b": sign("not_checked", []), "c": sign("not_checked", []), "d": sign("not_checked", [])})
    assert one["level"] == "Not enough information" and one["note"] and one["signs"][0]["status"] == "flagged", one
    two = score(defs4, {"a": sign("flagged", ["x"]), "b": sign("flagged", ["y"]), "c": sign("not_checked", []), "d": sign("not_checked", [])})
    assert two["level"] == "High" and two["note"] is None, two  # exactly 50% coverage may show High
    print("signs self-check OK", r["score"], r["level"])
