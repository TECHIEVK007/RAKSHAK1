# tools.py - finds the outside programs Rakshak uses (jadx, apktool, Tesseract, Ollama)
# and runs them safely: argument lists only (never a shell string), always with a timeout.
import os
import shutil
import subprocess

import requests

OLLAMA_URL = os.environ.get("RAKSHAK_OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("RAKSHAK_OLLAMA_MODEL", "qwen2.5-coder:7b")


def find(name):
    """Return the full path of a program, or None if it is not installed."""
    return shutil.which(name)


def run(args, timeout):
    """Run a program with a fixed argument list. Returns (ok, stdout_text).
    Every argument is a path or flag chosen by our code, never raw user text.
    Note: on Windows jadx/apktool are .bat files; that is only safe because no user text is in args."""
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout, shell=False,
                           stdin=subprocess.DEVNULL)
        return p.returncode == 0, p.stdout.decode("utf-8", "replace")
    except (subprocess.TimeoutExpired, OSError):
        return False, ""


def tesseract_langs():
    exe = find("tesseract")
    if not exe:
        return []
    ok, out = run([exe, "--list-langs"], timeout=15)
    return [line.strip() for line in out.splitlines()[1:]] if ok else []  # first line is a header


def java_ok():
    exe = find("java")
    if not exe:
        return False
    try:  # java prints its version to stderr
        p = subprocess.run([exe, "-version"], capture_output=True, timeout=15, shell=False)
        txt = p.stderr.decode("utf-8", "replace")
        major = txt.split('"')[1].split(".")[0]
        return int(major) >= 11
    except (subprocess.TimeoutExpired, OSError, IndexError, ValueError):
        return False


def ollama_status():
    """'ready', 'model missing' or 'not running'."""
    try:
        r = requests.get(OLLAMA_URL + "/api/tags", timeout=3)
        names = [m.get("name", "") for m in r.json().get("models", [])]
        return "ready" if any(n == OLLAMA_MODEL or n.split(":")[0] == OLLAMA_MODEL for n in names) else "model missing"
    except (requests.RequestException, ValueError):
        return "not running"


def status():
    """What is installed right now. The UI shows this, and each check uses it."""
    langs = tesseract_langs()
    java = java_ok()
    return {
        "java": java,
        "jadx": bool(find("jadx")) and java,
        "apktool": bool(find("apktool")) and java,
        "tesseract": "eng" in langs,
        "tesseract_telugu": "tel" in langs,
        "ollama": ollama_status(),
        "ollama_model": OLLAMA_MODEL,
    }


def ocr(image_path, telugu):
    """Read text from one screenshot with Tesseract. Returns '' on failure."""
    exe = find("tesseract")
    if not exe:
        return ""
    ok, out = run([exe, image_path, "stdout", "-l", "eng+tel" if telugu else "eng"], timeout=40)
    return out if ok else ""
