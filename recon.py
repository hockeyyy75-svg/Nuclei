"""Discovery profile, bounded redirects, and a compact inventory."""
import json
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_target(target):
    """Follow only the supplied hostname and its www counterpart, at most 5 hops."""
    initial = urlsplit(target)
    base = initial.hostname.removeprefix("www.")
    allowed = {initial.hostname, base, "www." + base}
    opener = build_opener(NoRedirect())
    chain = []
    current = target
    for _ in range(6):
        request = Request(current, headers={"User-Agent": "Nuclei-Recon/1.0"})
        try:
            response = opener.open(request, timeout=15)
        except HTTPError as error:
            response = error
        with response:
            status = response.code
            location = response.headers.get("Location")
        chain.append({"url": current, "status": status})
        if status not in (301, 302, 303, 307, 308) or not location:
            if status in (403, 429):
                print(f"Увага: початкова сторінка повернула HTTP {status}; результати можуть бути неповними.")
            return current, chain
        destination = urljoin(current, location)
        parsed = urlsplit(destination)
        if (parsed.scheme not in ("http", "https") or parsed.hostname not in allowed
                or parsed.username is not None or parsed.password is not None
                or (urlsplit(current).scheme == "https" and parsed.scheme == "http")):
            raise RuntimeError(f"Редирект за межі поточної цілі: {destination}. Введіть потрібну ціль окремо.")
        if any(item["url"] == destination for item in chain):
            raise RuntimeError("Циклічне перенаправлення цілі.")
        current = destination
    raise RuntimeError("Ціль має понад 5 перенаправлень.")


def profile_templates(root):
    # An explicit allowlist: never select the whole HTTP tree or CVE/default-login packs.
    required = [root / "exposed-panels", root / "technologies"]
    if not all(path.is_dir() for path in required):
        raise RuntimeError("Відсутні шаблони exposed-panels/technologies. Запустіть --update.")
    return required


def inventory(events):
    groups = {"panels": [], "panel_candidates": [], "technologies": []}
    seen = set()
    for event in events:
        path = str(event.get("template-path", event.get("template", ""))).replace("\\", "/")
        tags = event.get("info", {}).get("tags", [])
        group = "panels" if "exposed-panels/" in path or "panel" in tags else "technologies"
        if event.get("source") == "path-discovery":
            group = "panel_candidates"
        item = {"template": event.get("template-id", "unknown"),
                "name": event.get("info", {}).get("name", ""),
                "matcher": event.get("matcher-name", ""),
                "url": event.get("matched-at", event.get("host", "")),
                "details": event.get("extracted-results", [])}
        key = (group, item["template"], item["matcher"], item["url"])
        if key not in seen:
            groups[group].append(item)
            seen.add(key)
    return groups


def save_inventory(folder, events):
    groups = inventory(events)
    (folder / "inventory.json").write_text(json.dumps(groups, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["Nuclei Recon — інвентаризація", "Збіг шаблону означає виявлення, а не підтвердження вразливості."]
    for key, label in [("panels", "Панелі та сторінки входу за сигнатурами"), ("panel_candidates", "Кандидати на панелі / захищені шляхи"), ("technologies", "Технології та сервіси")]:
        lines.append(f"\n{label}: {len(groups[key])}")
        for item in groups[key]:
            lines.append(f"- {item['name']} [{item['matcher'] or item['template']}] — {item['url']}")
            if item["details"]:
                lines.append("  " + json.dumps(item["details"], ensure_ascii=False))
        if not groups[key]:
            lines.append("Збігів немає; це не доводить відсутності прихованих сторінок або технологій.")
    (folder / "inventory.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return groups
