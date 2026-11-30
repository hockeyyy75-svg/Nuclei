"""Interactive, single-target Nuclei launcher (Python standard library only)."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from bootstrap import ROOT, ensure_nuclei, ensure_templates
from recon import profile_templates, resolve_target, save_inventory
from discovery import discover


def normalize_target(value):
    value = value.strip()
    if not value or any(c.isspace() or ord(c) < 32 for c in value) or any(c in value for c in "\\,;#"):
        raise ValueError("Введіть один домен або HTTP(S) URL.")
    parsed = urlsplit(value if "://" in value else "https://" + value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("Потрібен домен або HTTP(S) URL без логіна та пароля.")
    host = parsed.hostname.encode("idna").decode("ascii").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.rstrip(".").split(".")):
            raise ValueError("Некоректне ім’я домену.")
    port = parsed.port  # Also validates malformed/out-of-range ports.
    if port == 0:
        raise ValueError("Порт має бути від 1 до 65535.")
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    return f"{parsed.scheme}://{authority}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")


def scan(binary, target, templates, rate, results, redirect_chain=None):
    selected = profile_templates(templates)
    results.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=datetime.now().strftime("%Y%m%d-%H%M%S-"), dir=results))
    output = folder / "findings.jsonl"
    output.touch()
    command = [str(binary), "-u", target]
    for path in selected:
        command.extend(["-t", str(path)])
    command += ["-type", "http", "-dut", "-fhr", "-mr", "5", "-ni", "-duc", "-nc",
               "-etags", "dos,fuzz,bruteforce", "-rl", str(rate), "-c", "5",
               "-timeout", "10", "-retries", "1", "-stats", "-si", "5",
               "-jsonl"]
    metadata = {"profile": "recon", "target": target, "redirect_chain": redirect_chain or [], "started_at": datetime.now(timezone.utc).isoformat(), "command": command, "status": "running"}
    summary = folder / "scan.json"
    summary.write_text(json.dumps(metadata, ensure_ascii=False, indent=2))
    print(f"\nЦіль: {target}\nРезультати: {folder}\nCtrl+C — зупинити сканування.\n", flush=True)
    process = None
    code = 1
    events = []
    save_inventory(folder, events)
    try:
        with (folder / "scan.log").open("w", encoding="utf-8") as log, output.open("a", encoding="utf-8") as findings:
            print("Перевірка типових шляхів панелей і сторінок входу…", flush=True)
            for event in discover(target, rate, folder):
                line = json.dumps(event, ensure_ascii=False) + "\n"
                findings.write(line)
                findings.flush()
                log.write(line)
                log.flush()
                events.append(event)
                save_inventory(folder, events)
                print(f"Кандидат: {event['matched-at']} — {'; '.join(event['extracted-results'])}", flush=True)
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, encoding="utf-8", errors="replace", start_new_session=True)
            for line in process.stdout:
                try:
                    event = json.loads(line)
                except ValueError:
                    event = None
                if isinstance(event, dict) and "template-id" in event:
                    findings.write(json.dumps(event, ensure_ascii=False) + "\n")
                    findings.flush()
                    events.append(event)
                    save_inventory(folder, events)
                    print(f"Знайдено: {event.get('info', {}).get('name', event['template-id'])} [{event.get('matcher-name', '')}] — {event.get('matched-at', '')}", flush=True)
                else:
                    print(line, end="", flush=True)
                log.write(line)
                log.flush()
            code = process.wait()
    except KeyboardInterrupt:
        code = 130
        print("\nЗупиняю сканування…", flush=True)
    finally:
        if process is not None:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            if process.stdout:
                process.stdout.close()
        metadata.update(status="completed" if code == 0 else "cancelled" if code == 130 else "failed",
                        exit_code=code, finished_at=datetime.now(timezone.utc).isoformat())
        summary.write_text(json.dumps(metadata, ensure_ascii=False, indent=2))
    print(f"\nСтатус: {metadata['status']}. Звіт: {folder}")
    return code


def main():
    parser = argparse.ArgumentParser(description="Nuclei Recon: панелі входу, технології та сервіси")
    parser.add_argument("target", nargs="?", help="Домен або URL; без аргументу — інтерактивне введення")
    parser.add_argument("--update", action="store_true", help="Оновити Nuclei і шаблони")
    parser.add_argument("--rate", type=int, default=10, help="Запитів/секунду (типово 10)")
    args = parser.parse_args()
    if not 1 <= args.rate <= 1000:
        parser.error("--rate має бути від 1 до 1000")
    print("\n=== Nuclei Recon: панелі, стек, сервіси ===\nСкануйте лише власні цілі або цілі з дозволом на тестування.\n")
    binary = ensure_nuclei(args.update)
    templates = ensure_templates(binary, args.update)
    while True:
        try:
            target = normalize_target(args.target if args.target is not None else input("Цільовий домен або URL → "))
            break
        except (ValueError, UnicodeError) as error:
            print(f"Помилка: {error}", file=sys.stderr)
            if args.target is not None:
                return 2
    effective, chain = resolve_target(target)
    if effective != target:
        print(f"Перенаправлення: {target} → {effective}")
        if urlsplit(target).path == "/":
            parsed = urlsplit(effective)
            effective = f"{parsed.scheme}://{parsed.netloc}/"
    return scan(binary, effective, templates / "http", args.rate, ROOT / "results", chain)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nВихід.")
        sys.exit(130)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Помилка запуску: {error}", file=sys.stderr)
        sys.exit(1)
