"""Small, evidence-based path discovery independent of product signatures."""
import hashlib
import json
import re
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, build_opener

from recon import NoRedirect

PATHS = ("admin", "admin/", "admin/login", "admin/site/login", "administrator/",
         "login", "site/login", "backend/", "dashboard/", "manage/", "wp-admin/", "wp-login.php")


def probe(opener, url):
    request = Request(url, headers={"User-Agent": "Nuclei-Recon/1.0", "Cache-Control": "no-cache"})
    try:
        try:
            response = opener.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            body = response.read(131072).decode("utf-8", errors="replace")
            return {"url": url, "status": response.code,
                    "location": response.headers.get("Location", ""), "body": body}
    except (URLError, OSError) as error:
        return {"url": url, "error": str(error)}


def signature(observation):
    path = urlsplit(observation["url"]).path
    body = observation.get("body", "").replace(path, "<PATH>")
    location = observation.get("location", "").replace(path, "<PATH>")
    return observation.get("status"), location, hashlib.sha256(body.encode()).hexdigest()


def classify(observation, controls):
    if "error" in observation:
        return None
    status = observation["status"]
    location = observation.get("location", "")
    body = observation.get("body", "")
    for control in controls:
        if "error" in control:
            continue
        # Catch-all login redirects and identical soft-404 pages are not path evidence.
        if (signature(observation) == signature(control)
                or (300 <= status < 400 and status == control.get("status")
                    and location == control.get("location"))):
            return None
    reason = None
    if status in (301, 302, 303, 307, 308) and re.search(r"(?:^|/)(?:login|signin|sign-in|auth)(?:[/?#]|$)", urlsplit(urljoin(observation["url"], location)).path, re.I):
        reason = "redirect-to-login"
    elif status == 200 and re.search(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", body, re.I):
        reason = "password-form"
    elif status in (401, 403):
        reason = "restricted-path"
    if not reason:
        return None
    destination = urljoin(observation["url"], location) if location else None
    details = [f"HTTP {status}", f"evidence={reason}", "candidate: product and access not confirmed"]
    if destination:
        details.append(f"Location: {destination}")
        if urlsplit(observation["url"]).scheme == "https" and urlsplit(destination).scheme == "http":
            details.append("HTTPS→HTTP redirect advertised; destination not followed")
    if any("error" in c for c in controls):
        details.append("Some control requests failed; soft-404 filtering incomplete")
    return {"template-id": "generic-admin-candidate", "matcher-name": reason,
            "info": {"name": "Кандидат на панель / сторінку входу", "severity": "info", "tags": ["panel-candidate"]},
            "matched-at": observation["url"], "extracted-results": details,
            "source": "path-discovery", "http-status": status, "location": location}


def discover(target, rate, folder):
    """Yield candidates; preserve observations, including negative/error evidence."""
    parsed = urlsplit(target)
    base = f"{parsed.scheme}://{parsed.netloc}/"
    prefix = parsed.path.rstrip("/") + "/"
    paths = list(dict.fromkeys(["/" + p for p in PATHS] + [prefix + p for p in PATHS]))
    # Controls in both the root and admin subtree catch common catch-all routing.
    token = "recon-missing-" + uuid.uuid4().hex
    controls = []
    opener = build_opener(NoRedirect())
    last = 0.0
    with (folder / "discovery.jsonl").open("w", encoding="utf-8") as log:
        for path, control in [("/" + token, True), ("/admin/" + token, True)] + [(p, False) for p in paths]:
            time.sleep(max(0, 1 / rate - (time.monotonic() - last)))
            last = time.monotonic()
            observation = probe(opener, urljoin(base, path))
            evidence = classify(observation, controls) if not control else None
            record = {**observation, "control": control, "classification": evidence and evidence["matcher-name"]}
            log.write(json.dumps(record, ensure_ascii=False) + "\n")
            log.flush()
            if observation.get("status") == 429:
                raise RuntimeError("HTTP 429 під час розвідки шляхів. Запуск зупинено; часткові результати збережено.")
            if control:
                controls.append(observation)
            elif evidence:
                yield evidence
