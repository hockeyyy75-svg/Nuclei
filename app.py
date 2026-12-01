"""Origin-IP inventory CLI; Python 3.10+ standard library only."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from ip_recon import normalize_hostname, normalize_ip, parse_ports, run
from sources import registry


def main(argv=None):
    parser = argparse.ArgumentParser(description="Origin IP: відкриті джерела та прямий TCP/HTTP/TLS inventory")
    parser.add_argument("ip", nargs="?", help="IPv4/IPv6; без аргументу — інтерактивне введення")
    parser.add_argument("--list-sources", action="store_true", help="Джерела, ключі, обмеження та документація")
    parser.add_argument("--sources", help="Назви джерел через кому; none — лише прямі перевірки")
    parser.add_argument("--passive", action="store_true", help="Лише зовнішні джерела, без прямих перевірок")
    parser.add_argument("--active", action="store_true", help=argparse.SUPPRESS)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--full", action="store_true", help="Перевірити всі 65535 TCP-портів")
    scope.add_argument("--ports", help="Явно задати TCP-порти замість типової вибірки")
    parser.add_argument("--http-ports", help="Порти HTTP для GET /")
    parser.add_argument("--https-ports", help="Порти TLS+HTTP для GET /")
    parser.add_argument("--hostname", help="Host/SNI; з’єднання залишається на вказаному IP")
    parser.add_argument("--services", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--nginx-fingerprint", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--timeout", type=float, default=2, help="Таймаут операції, 0.1–60 с")
    parser.add_argument("--rate", type=float, default=100, help="Початків запитів/з’єднань за секунду, 0.1–100")
    parser.add_argument("--results", type=Path, default=Path(__file__).resolve().parent / "results")
    args = parser.parse_args(argv)
    if not 0.1 <= args.timeout <= 60 or not 0.1 <= args.rate <= 100:
        parser.error("--timeout: 0.1–60; --rate: 0.1–100")
    if args.passive and any((args.full, args.ports, args.http_ports, args.https_ports, args.hostname, args.services, args.nginx_fingerprint)):
        parser.error("--passive несумісний із параметрами прямих перевірок")
    try:
        if args.list_sources:
            print(json.dumps([asdict(s) for s in registry(normalize_ip(args.ip or "8.8.8.8"))], ensure_ascii=False, indent=2))
            return 0
        ip = normalize_ip(args.ip if args.ip is not None else input("Origin IPv4/IPv6 → "))
        hostname = normalize_hostname(args.hostname) if args.hostname else None
        ports = [] if args.passive else parse_ports("1-65535") if args.full else parse_ports(args.ports) if args.ports else None
        http_ports = parse_ports(args.http_ports) if args.http_ports else None
        https_ports = parse_ports(args.https_ports) if args.https_ports else None
        if http_ports or https_ports:
            if ports is None:
                from port_plan import default_ports
                ports, _ = default_ports()
            ports = sorted(set(ports) | set(http_ports or []) | set(https_ports or []))
        selected = None if args.sources is None else [] if args.sources == "none" else args.sources.split(",")
        if selected == [] and args.passive:
            parser.error("--sources none несумісний із --passive")
        return run(ip, args.results, selected, not args.passive, ports, hostname,
                   args.timeout, args.rate, http_ports, https_ports, not args.passive, not args.passive,
                   automatic=not args.passive)
    except (ValueError, UnicodeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
    except OSError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        sys.exit(1)
