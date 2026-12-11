# link.py - checks a website link WITHOUT running its scripts.
# Safety: only http/https, no localhost/private/internal IPs (checked again on every redirect),
# max 3 redirects, timeouts, and a 1 MB page cap. The page is parsed as plain HTML by BeautifulSoup.
import datetime
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests
import whois
from bs4 import BeautifulSoup

from .signs import RULES, all_keywords, find_keywords, score, sign

MAX_BYTES = 1024 * 1024
MAX_REDIRECTS = 3
TIMEOUT = (5, 10)  # (connect, read) seconds


class BlockedURL(ValueError):
    pass


class Unresolvable(BlockedURL):
    """The name does not resolve: we can't fetch the page, but WHOIS and the APK match still work."""


def check_url_allowed(url):
    """Raise BlockedURL unless url is http(s) to a public internet address."""
    if len(url) > 2048:
        raise BlockedURL("Link is too long.")
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise BlockedURL("Only http and https links can be checked.")
    host = (p.hostname or "").strip(".").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise BlockedURL("Local or internal addresses are not allowed.")
    if p.username or p.password:
        raise BlockedURL("Links with embedded usernames or passwords are not allowed.")
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80))
    except socket.gaierror:
        raise Unresolvable("The website's name could not be found (DNS lookup failed), so the page was not fetched.")
    except (UnicodeError, ValueError):
        raise BlockedURL("This link is not a valid web address.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise BlockedURL("Links to private, local or internal network addresses are blocked.")
    # shortcut: DNS could change between this check and the real request (DNS rebinding); pin the IP if this ever runs as a shared server
    return host


def fetch(url):
    """Fetch a page safely. Returns (final_url, html_text, redirect_chain)."""
    chain = []
    with requests.Session() as s:
        s.trust_env = False  # ignore system proxies so the IP checks above stay true
        for _ in range(MAX_REDIRECTS + 1):
            check_url_allowed(url)
            r = s.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True,
                      headers={"User-Agent": "Rakshak-safety-checker/1.0"})
            if r.is_redirect:
                chain.append(url)
                url = urljoin(url, r.headers.get("Location", ""))
                r.close()
                continue
            ctype = r.headers.get("Content-Type", "")
            if "html" not in ctype and "text" not in ctype:
                r.close()
                return url, "", chain
            body = b""
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    body = body[:MAX_BYTES]  # page-size cap: only the first 1 MB is read
                    break
            r.close()
            return url, body.decode(r.encoding or "utf-8", "replace"), chain
    raise BlockedURL("Too many redirects.")


def domain_age_days(host):
    """Days since the domain was registered, or None if WHOIS has no answer."""
    try:
        created = whois.whois(host, timeout=10).creation_date  # socket lookup, no shell command
    except Exception:  # WHOIS servers vary a lot; any failure means "not checked"
        return None
    if isinstance(created, list):
        created = min(created)
    if not isinstance(created, datetime.datetime):
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=datetime.timezone.utc)
    return (datetime.datetime.now(datetime.timezone.utc) - created).days


def page_findings(html):
    """Look for sensitive form fields and urgent wording in page HTML (no scripts run)."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()  # we never run scripts; we also drop them from the text we read
    patterns = next(d for d in RULES["link_signs"] if d["id"] == "sensitive_fields")["field_patterns"]
    fields = []
    for el in soup.find_all(["input", "select", "textarea"]):
        label = " ".join(str(el.get(a, "")) for a in ("name", "id", "placeholder", "aria-label", "autocomplete")).lower()
        lab = soup.find("label", attrs={"for": el.get("id")}) if el.get("id") else None
        if lab:
            label += " " + lab.get_text(" ").lower()
        hit = next((p for p in patterns if p in label), None)
        if hit:
            fields.append(f'Form field asks for "{hit}" ({label.strip()[:80]})')
    text = soup.get_text(" ", strip=True)[:200_000]
    urgent_kw = all_keywords(next(d for d in RULES["link_signs"] if d["id"] == "urgent_wording")["keywords"])
    return fields[:5], find_keywords(text, urgent_kw), text


def check_link(url, apk_urls, apk_level="", online=True):
    """Return a scored result for one link. Raises BlockedURL for unsafe or invalid links.
    apk_level is the risk level of the app the apk_urls came from."""
    url = url.strip()
    try:
        host = check_url_allowed(url)
    except Unresolvable:
        host = urlparse(url).hostname.strip(".").lower()  # page won't be fetched (fetch re-checks and stops)
    R = {}

    age = domain_age_days(host) if online else None
    max_age = next(d for d in RULES["link_signs"] if d["id"] == "new_domain")["max_age_days"]
    if age is None:
        R["new_domain"] = sign("not_checked", ["WHOIS registration date not available."])
    elif age < max_age:
        R["new_domain"] = sign("flagged", [f"Domain registered only {age} days ago."])
    else:
        R["new_domain"] = sign("passed", [f"Domain is about {age // 365} year(s) old."])

    final_url, html, chain, page_text = url, "", [], ""
    try:
        final_url, html, chain = fetch(url)
        fetch_note = None
    except BlockedURL as e:
        fetch_note = str(e)
    except requests.RequestException:
        fetch_note = "The page could not be fetched (timeout or connection error)."
    if html:
        fields, urgent, page_text = page_findings(html)
        R["sensitive_fields"] = sign("flagged", fields) if fields else sign("passed", ["No PIN, card or CVV fields found."])
        R["urgent_wording"] = sign("flagged", urgent) if urgent else sign("passed", ["No urgent reward/refund wording found."])
    else:
        why = fetch_note or "The link did not return an HTML page."
        R["sensitive_fields"] = sign("not_checked", [why])
        R["urgent_wording"] = sign("not_checked", [why])

    if not apk_urls:
        R["apk_url_match"] = sign("not_checked", ["No APK URLs to compare (check an app first in this session)."])
    else:
        hosts = {urlparse(final_url).hostname, host}
        matches = [u for u in apk_urls if urlparse(u).hostname in hosts][:5]
        if not matches:
            R["apk_url_match"] = sign("passed", ["No URL from the APK points to this website."])
        elif apk_level in ("Medium", "High"):  # a link only matters if the app it came from looked risky
            R["apk_url_match"] = sign("flagged", [f"APK ({apk_level} risk) contains: {m}" for m in matches])
        else:
            R["apk_url_match"] = sign("passed", [f"This link is in the APK, but that app showed {apk_level or 'no'} risk: {matches[0]}"])

    result = score(RULES["link_signs"], R)
    result["found"] = {"final_url": final_url, "redirects": chain, "domain_age_days": age}
    result["_page_text"] = page_text[:3000]  # for the local AI summary only; removed before sending
    return result


if __name__ == "__main__":
    # quick self-check: run `python -m backend.link`
    for bad in ["ftp://x.example", "http://127.0.0.1/", "http://localhost:8000", "http://10.0.0.5/",
                "http://169.254.169.254/", "http://[::1]/", "file:///etc/passwd", "http://user:pw@example.com"]:
        try:
            check_url_allowed(bad)
            raise SystemExit(f"NOT BLOCKED: {bad}")
        except BlockedURL:
            pass
    f, u, _ = page_findings('<form><input name="upi_pin"><label for="c">CVV</label><input id="c"></form>'
                            '<p>Claim your reward now!</p><script>alert(1)</script>')
    assert len(f) == 2 and u, (f, u)
    print("link self-check OK")
