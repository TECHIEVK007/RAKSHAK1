# Rakshak (రక్షక్): check before you pay

Rakshak is a local web app that looks for common warning signs in:

1. **Check an app**: an APK file, a promo message and screenshots
2. **Check a link**: a website address
3. **Check a UPI ID**: a payment ID like `name@bank`

It shows a **risk level** (Low 0–29, Medium 30–69, High 70–100), a **coverage** figure (how many signs could
really be checked) and the **evidence** for every sign. A sign that could not be checked is shown as
**"Not checked"** and left out of the score; it is never counted as passed.
Results describe risk signs only. They never say a company is a scam or fraud.

Everything runs on your own computer at `http://127.0.0.1:8000`. Uploaded and decompiled files are deleted
right after each check. Rakshak never asks for your UPI PIN, OTP or password.

## Install

You need **Python 3.10+** (tested with 3.12). Open a terminal in this folder:

```
python -m venv .venv
.venv\Scripts\activate            (Windows)     or     source .venv/bin/activate   (Mac/Linux)
pip install -r requirements.txt
```

### Optional tools (each missing tool makes its part "not checked")

| Tool | Used for | How to install (Windows) |
|---|---|---|
| Java JDK 11+ | needed by jadx and apktool | `winget install EclipseAdoptium.Temurin.17.JDK` |
| jadx | decompile app code: URLs, UPI IDs, wallets, payment code | Download the zip from https://github.com/skylot/jadx/releases, unzip it (for example to `C:\tools\jadx`) and add its `bin` folder to PATH |
| apktool | read the manifest: package name, permissions, app text | Follow https://apktool.org/docs/install (Windows: put `apktool.bat` and `apktool.jar` in a folder on PATH) |
| Tesseract OCR + English + Telugu | read text from screenshots | Install from https://github.com/UB-Mannheim/tesseract/wiki and tick **Telugu** under "Additional language data"; add `C:\Program Files\Tesseract-OCR` to PATH |
| Ollama + Qwen2.5-Coder | short English explanation and extra observations | Install from https://ollama.com, then run `ollama pull qwen2.5-coder:7b` (or `qwen2.5-coder:3b` on a slow laptop) |

Check a tool works by running `java -version`, `jadx --version`, `apktool --version`, `tesseract --list-langs`
(the list should include `eng` and `tel`), and `ollama list`. Restart Rakshak after installing anything.
The top of the page shows which tools Rakshak found.

To use a different Ollama model, set an environment variable before starting, for example
`set RAKSHAK_OLLAMA_MODEL=qwen2.5-coder:3b` (Windows) or `export RAKSHAK_OLLAMA_MODEL=qwen2.5-coder:3b`.

## Run

```
python -m backend.main
```

Open http://127.0.0.1:8000 in your browser. The server only listens on 127.0.0.1, so other computers
can't reach it.

## Test

With the server running, in a second terminal:

```
python -m backend.signs           # scoring self-check (offline)
python -m backend.link            # link-safety self-check (offline)
python tests/smoke_test.py        # end-to-end checks of all three tabs, including bad and oversized inputs
```

## What each file does

| File | What it does |
|---|---|
| `backend/main.py` | The FastAPI web server: routes, upload checks (type, size, real file signature), random temp folders that are always deleted, request size limit, CORS and security headers. |
| `backend/apk.py` | Static APK analysis: zip-slip and zip-bomb checks, runs apktool and jadx with timeouts, confirms nothing was written outside the temp folder, then extracts package, permissions, URLs, UPI IDs, wallets and payment code. The APK is never installed or run. |
| `backend/signs.py` | The 9 app warning signs, Google Play and CoinGecko lookups, and the score/coverage maths shared by all tabs. |
| `backend/link.py` | Link checks: blocks non-http(s), localhost and private/internal IPs (on every redirect), max 3 redirects, timeouts, 1 MB cap, WHOIS domain age, and HTML parsing with BeautifulSoup (scripts are never run). A link that doesn't resolve still gets the WHOIS and APK-match checks. A link found in an APK only counts as a warning if that app scored Medium or High. |
| `backend/llm.py` | For Medium and High results, asks local Ollama for a short English explanation of the flagged signs; Telugu always comes from a fixed template. Low results use the template only. Optional extra AI observations (off by default, `ai.extra_observations` in rules.json) are kept only if they quote text actually found in the extracted data. Treats all extracted text as untrusted and can't change the score. |
| `backend/tools.py` | Finds jadx, apktool, Tesseract, Java and Ollama, and runs programs safely (argument lists, no shell, timeouts). Also does OCR. |
| `backend/rules.json` | Keywords and regex patterns (like "3% daily") in English, Telugu and Hinglish, the weight of every sign, level thresholds, words to ignore before "token"/"coin", risky permissions, payment-code patterns, and the AI observations switch. Edit this to tune Rakshak. |
| `frontend/index.html` | The page with the three tabs, the consent line and the high-risk help panel. |
| `frontend/app.js` | Sends checks to the server and shows results. Untrusted text is only displayed as plain text. |
| `frontend/style.css` | Page styling. |
| `samples/` | Made-up promo messages, links, UPI IDs and a fake risky page for testing. All names are invented and links use `.example` domains. |
| `tests/smoke_test.py` | End-to-end test script run against the live server. |
| `requirements.txt` | Exact Python package versions. |

## How the score works

Each sign has a weight in `rules.json`. Score = (weights of flagged signs ÷ weights of **checked** signs) × 100.
Coverage = checked signs ÷ all signs. With no checked signs the level is "Not enough information". If fewer than half the signs could be checked, a High result is shown as "Not enough information" instead, with the warning signs that were found and a note that more checks were not possible.
The 9 app signs are: APK only, UPI instead of blockchain, no transaction hashes, token with no market listing,
fixed or guaranteed returns, referral-driven earnings, withdrawal problems, targeting students with easy
income, and changing payment UPI IDs or wallets.

## Privacy and safety

- Files are saved under random names in a temporary folder and deleted after every check, even on errors.
- No uploaded content, page text or personal data is logged or stored.
- The local AI only sees short extracted parts. Instructions inside app, page or screenshot text are never followed.
- Before uploading, blur other people's names, phone numbers and account details.
- Online lookups made during checks: Google Play (package name), CoinGecko (token name), WHOIS (domain) and the
  link you ask Rakshak to check.

## Known limits

- The UPI "seen before" list is a small made-up demo list (`samples/upi_ids.json`). For a real check, use the
  I4C Suspect Repository on https://cybercrime.gov.in.
- A link's DNS is checked before fetching. A domain that changes its DNS between that check and the fetch
  (DNS rebinding) isn't fully prevented. That's acceptable for a local, single-user tool.
- Keyword matching is simple text matching, so it can miss reworded messages or flag innocent ones.
