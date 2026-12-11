# apk.py - static APK analysis. The APK is NEVER installed or run.
# 1) check the zip is safe (no zip-slip paths, no zip bomb), 2) decompile with apktool + jadx
# into our own temp folder, 3) confirm nothing escaped that folder, 4) pull out key facts.
import os
import re
import zipfile

from . import tools

MAX_ENTRIES = 20000
MAX_UNZIPPED = 600 * 1024 * 1024      # 600 MB total uncompressed: stops zip bombs
MAX_SOURCE_READ = 30 * 1024 * 1024    # read at most 30 MB of decompiled code
DECOMPILE_TIMEOUT = 240               # seconds per tool

URL_RE = re.compile(r"https?://[^\s\"'<>\\)]{4,200}", re.I)
# a backslash before the match means a decompiled escape like "\u0003@BX", not a real UPI ID
UPI_RE = re.compile(r"(?<![\w.\\])([\w.\-]{2,64}@[a-zA-Z][a-zA-Z0-9]{1,63})(?![\w@-]|\.\w)")  # "\.\w" skips emails like a@b.com
WALLET_RE = re.compile(r"\b(0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33})\b")
TXHASH_RE = re.compile(r"\b(0x)?[a-fA-F0-9]{64}\b")


def zip_is_safe(apk_path):
    """Reject APKs with '..' or absolute paths inside (zip-slip) or huge unpacked size.
    Returns (ok, reason)."""
    try:
        with zipfile.ZipFile(apk_path) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, OSError):
        return False, "File is not a valid APK (not a zip archive)."
    if len(infos) > MAX_ENTRIES:
        return False, "APK has too many files inside."
    if sum(i.file_size for i in infos) > MAX_UNZIPPED:
        return False, "APK unpacks to an unsafe size."
    for i in infos:
        name = i.filename.replace("\\", "/")
        if name.startswith("/") or ".." in name.split("/") or re.match(r"^[A-Za-z]:", name):
            return False, "APK contains unsafe file paths (zip-slip attempt)."
    if "AndroidManifest.xml" not in {i.filename for i in infos}:
        return False, "File is not an Android app (no AndroidManifest.xml)."
    return True, ""


def stayed_inside(folder):
    """After decompiling, make sure every file is really inside our folder (no traversal, no links)."""
    root = os.path.realpath(folder)
    for dirpath, dirnames, filenames in os.walk(folder):
        for n in dirnames + filenames:
            p = os.path.join(dirpath, n)
            if os.path.islink(p) or not os.path.realpath(p).startswith(root + os.sep):
                return False
    return True


def _read_text_files(folder, exts, budget):
    """Yield (relative_path, text) for files with these extensions, up to a total byte budget."""
    for dirpath, _, filenames in os.walk(folder):
        for n in filenames:
            if not n.endswith(exts):
                continue
            p = os.path.join(dirpath, n)
            try:
                size = os.path.getsize(p)
                if size > budget[0]:
                    return
                budget[0] -= size
                with open(p, encoding="utf-8", errors="replace") as f:
                    yield os.path.relpath(p, folder), f.read()
            except OSError:
                continue


def analyse(apk_path, work_dir, rules):
    """Decompile and extract facts. Returns a dict; fields stay None when a tool is missing."""
    st = tools.status()
    facts = {"decompiled": False, "notes": [], "package": None, "permissions": [], "risky_permissions": [],
             "urls": [], "upi_ids": [], "wallets": [], "payment_code": [], "app_strings": ""}

    ok, reason = zip_is_safe(apk_path)
    if not ok:
        facts["notes"].append(reason)
        facts["rejected"] = True
        return facts

    # apktool: decodes AndroidManifest.xml and res/values/strings.xml (-s skips smali to save time)
    if st["apktool"]:
        out = os.path.join(work_dir, "apktool_out")
        ok, _ = tools.run([tools.find("apktool"), "d", "-f", "-s", "-o", out, apk_path], DECOMPILE_TIMEOUT)
        if ok and stayed_inside(out):
            facts["decompiled"] = True
            try:
                with open(os.path.join(out, "AndroidManifest.xml"), encoding="utf-8", errors="replace") as f:
                    manifest = f.read(2_000_000)
                # Regex instead of an XML parser: avoids XML entity attacks from a hostile manifest.
                m = re.search(r'<manifest[^>]*\spackage="([\w.]{1,200})"', manifest)
                facts["package"] = m.group(1) if m else None
                perms = re.findall(r'<uses-permission[^>]*android:name="([\w.]{1,200})"', manifest)
                facts["permissions"] = sorted(set(perms))
                facts["risky_permissions"] = [p for p in facts["permissions"]
                                              if p.split(".")[-1] in rules["risky_permissions"]]
            except OSError:
                facts["notes"].append("apktool ran but the manifest could not be read.")
            strings_xml = "".join(t for _, t in _read_text_files(os.path.join(out, "res"), ("strings.xml",), [5_000_000]))
            facts["app_strings"] = " ".join(re.findall(r">([^<]{3,300})<", strings_xml))[:200_000]
        else:
            facts["notes"].append("apktool could not decode this APK (or timed out).")
    else:
        facts["notes"].append("apktool is not installed: manifest and permissions not checked.")

    # jadx: decompiles code to Java so we can search for URLs, UPI IDs, wallets and payment code
    if st["jadx"]:
        out = os.path.join(work_dir, "jadx_out")
        tools.run([tools.find("jadx"), "--no-res", "-d", out, apk_path], DECOMPILE_TIMEOUT)  # jadx exits 1 on minor errors
        if os.path.isdir(out) and stayed_inside(out):
            facts["decompiled"] = True
            urls, upis, wallets, pay = set(), set(), set(), {}
            for rel, text in _read_text_files(out, (".java",), [MAX_SOURCE_READ]):
                urls.update(u.rstrip(".,;") for u in URL_RE.findall(text))
                upis.update(UPI_RE.findall(text))
                wallets.update(WALLET_RE.findall(text))
                low = text.lower()
                for pat in rules["payment_code_patterns"]:
                    if pat in low and len(pay.setdefault(pat, [])) < 3:
                        pay[pat].append(rel.replace("\\", "/"))
            # skip schema/library URLs that every app contains
            noise = ("schemas.android.com", "www.w3.org", "apache.org", "googleapis.com", "google.com", "github.com")
            facts["urls"] = sorted(u for u in urls if not any(x in u for x in noise))[:200]
            facts["upi_ids"] = sorted(upis)[:50]
            facts["wallets"] = sorted(wallets)[:50]
            facts["payment_code"] = [{"pattern": k, "files": v} for k, v in pay.items()]
        else:
            facts["notes"].append("jadx could not decompile this APK (or timed out).")
    else:
        facts["notes"].append("jadx is not installed: code, URLs and payment code not checked.")
    return facts
