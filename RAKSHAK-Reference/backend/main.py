# main.py - the FastAPI web server. Serves the frontend and three checks:
#   POST /api/check-app   (APK + promo text + screenshots)
#   POST /api/check-link  (a website link)
#   POST /api/check-upi   (a UPI ID)
# Run with:  python -m backend.main   (listens on 127.0.0.1:8000 only)
import os
import re
import secrets
import tempfile
from typing import Literal

import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool  # runs slow work off the main loop
from pydantic import BaseModel, Field

from . import apk, link, llm, signs, tools

HOST, PORT = "127.0.0.1", 8000
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Upload limits (bytes)
MAX_APK = 50 * 1024 * 1024
MAX_IMAGE = 5 * 1024 * 1024
MAX_IMAGES = 5
MAX_TEXT = 10_000                 # characters of promo text
MAX_REQUEST = MAX_APK + MAX_IMAGES * MAX_IMAGE + 1024 * 1024
MAGIC = {".apk": [b"PK\x03\x04"], ".png": [b"\x89PNG\r\n\x1a\n"], ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"]}

I4C_URL = "https://cybercrime.gov.in/Webform/suspect_search_repository.aspx"
UPI_FORMAT = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.\-_]{1,255}@[a-zA-Z][a-zA-Z0-9]{1,63}$")

app = FastAPI(title="Rakshak", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=[f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"],
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def limits_and_headers(request: Request, call_next):
    """Reject oversized requests before reading them, and add safe browser headers."""
    if request.method == "POST":
        size = request.headers.get("content-length")
        if size is None or not size.isdigit():
            return JSONResponse({"detail": "Request size is required."}, status_code=411)
        if int(size) > MAX_REQUEST:
            return JSONResponse({"detail": "Upload is too large."}, status_code=413)
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


async def save_upload(f: UploadFile, folder, allowed_exts, limit):
    """Save an upload under a random name after checking extension, size and file signature."""
    ext = os.path.splitext(f.filename or "")[1].lower()
    if ext not in allowed_exts:
        raise HTTPException(400, f"File type {ext or '(none)'} is not allowed. Allowed: {', '.join(allowed_exts)}")
    path = os.path.join(folder, secrets.token_hex(16) + ext)  # never use the user's file name on disk
    size = 0
    with open(path, "wb") as out:
        while chunk := await f.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, f"File is too large (limit {limit // (1024 * 1024)} MB).")
            out.write(chunk)
    with open(path, "rb") as fh:
        head = fh.read(8)
    if not any(head.startswith(m) for m in MAGIC[ext]):
        raise HTTPException(400, f"File content does not match a real {ext} file.")
    return path


@app.get("/api/status")
def status():
    return tools.status()


@app.post("/api/check-app")
async def check_app(consent: str = Form(...), promo: str = Form(""),
                    apk_file: UploadFile | None = File(None), screenshots: list[UploadFile] = File([])):
    if consent != "yes":
        raise HTTPException(400, "Please accept the consent note before uploading.")
    if len(promo) > MAX_TEXT:
        raise HTTPException(400, f"Promo message is too long (max {MAX_TEXT} characters).")
    screenshots = [s for s in screenshots if s.filename]
    if len(screenshots) > MAX_IMAGES:
        raise HTTPException(400, f"At most {MAX_IMAGES} screenshots.")
    if apk_file is not None and not apk_file.filename:
        apk_file = None
    if not promo.strip() and apk_file is None and not screenshots:
        raise HTTPException(400, "Add an APK, a promo message or a screenshot to check.")

    st = await run_in_threadpool(tools.status)
    # Everything uploaded or decompiled lives in this folder, which is deleted when the block ends,
    # even if an error happens part-way through.
    with tempfile.TemporaryDirectory(prefix="rakshak_", ignore_cleanup_errors=True) as work:
        try:
            facts = None
            if apk_file is not None:
                apk_path = await save_upload(apk_file, work, (".apk",), MAX_APK)
                facts = await run_in_threadpool(apk.analyse, apk_path, work, signs.RULES)
                if facts.get("rejected"):
                    raise HTTPException(400, facts["notes"][0])

            ocr_text, ocr_note = "", None
            if screenshots:
                paths = [await save_upload(s, work, (".png", ".jpg", ".jpeg"), MAX_IMAGE) for s in screenshots]
                if st["tesseract"]:
                    ocr_text = "\n".join([await run_in_threadpool(tools.ocr, p, st["tesseract_telugu"]) for p in paths])[:50_000]
                    ocr_note = f"Read {len(ocr_text.strip())} characters from {len(paths)} screenshot(s)."
                else:
                    ocr_note = "Tesseract is not installed: screenshots were not read (not checked)."
        finally:
            for f in [apk_file, *screenshots]:
                if f is not None:
                    await f.close()

        result = await run_in_threadpool(signs.app_signs, promo, ocr_text, facts)
    # temp folder is gone here

    key_parts = {
        "package": facts and facts["package"],
        "risky_permissions": facts and facts["risky_permissions"],
        "urls_sample": facts and facts["urls"][:15],
        "payment_code": facts and facts["payment_code"],
        "promo_excerpt": promo[:1500],
        "screenshot_text_excerpt": ocr_text[:1500],
        "app_text_excerpt": facts and facts["app_strings"][:1500],  # raw data only: AI must quote from these
    }
    return {
        "result": result,
        "apk": facts and {k: facts[k] for k in ("package", "permissions", "risky_permissions", "urls",
                                                "payment_code", "notes", "decompiled")},
        "screenshots": ocr_note,
        "ai": await run_in_threadpool(llm.explain, "app", key_parts, result),
    }


class LinkIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    apk_urls: list[str] = Field(default=[], max_length=200)
    apk_level: Literal["", "Low", "Medium", "High", "Not enough information"] = ""  # risk level of that app


@app.post("/api/check-link")
def check_link(body: LinkIn):
    if any(len(u) > 2048 for u in body.apk_urls):
        raise HTTPException(400, "APK URL list contains an invalid entry.")
    try:
        result = link.check_link(body.url, body.apk_urls, body.apk_level)
    except link.BlockedURL as e:
        raise HTTPException(400, str(e))
    page_text = result.pop("_page_text")
    key_parts = {"url": result["found"]["final_url"], "redirects": result["found"]["redirects"],
                 "page_text_excerpt": page_text[:2000]}
    return {"result": result, "ai": llm.explain("link", key_parts, result)}


class UpiIn(BaseModel):
    upi_id: str = Field(min_length=3, max_length=320)


@app.post("/api/check-upi")
def check_upi(body: UpiIn):
    upi = body.upi_id.strip()
    if not UPI_FORMAT.match(upi):
        raise HTTPException(400, "This does not look like a valid UPI ID (format: name@bank).")
    seen = upi.lower() in signs.SAMPLE_UPI
    R = {"seen_in_samples": signs.sign("flagged", ["This ID is in Rakshak's demo list of reported IDs."]) if seen
         else signs.sign("passed", ["Not in Rakshak's small demo list. This does not mean it is safe."])}
    result = signs.score(signs.RULES["upi_signs"], R)
    result["found"] = {"valid_format": True, "i4c_url": I4C_URL}
    return {"result": result, "ai": llm.template(result)}  # nothing extracted to send to the AI here


# The frontend (index.html, app.js, style.css) is served from the same local address.
app.mount("/", StaticFiles(directory=os.path.join(ROOT, "frontend"), html=True), name="frontend")

if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT)  # 127.0.0.1 only: not reachable from other computers
