"""Local port selection; frequencies come from installed Nmap data when available."""
from pathlib import Path

FALLBACK = (21,22,23,25,53,80,81,110,111,135,139,143,389,443,445,465,587,636,993,995,
            1080,1433,1521,2049,2375,2376,3000,3128,3306,3389,5000,5432,5601,5900,
            5985,5986,6379,6443,8000,8008,8080,8081,8088,8443,8888,9000,9090,9200,
            9300,9443,10000,11211,27017)


def default_ports(paths=None):
    paths = paths if paths is not None else (
        Path('/usr/share/nmap/nmap-services'), Path('/usr/local/share/nmap/nmap-services'),
        Path('/opt/homebrew/share/nmap/nmap-services'))
    for path in paths:
        try:
            ranked = {}
            for line in Path(path).read_text(encoding='utf-8').splitlines():
                fields = line.split('#', 1)[0].split()
                if len(fields) < 3 or not fields[1].endswith('/tcp'):
                    continue
                try:
                    port, frequency = int(fields[1][:-4]), float(fields[2])
                    if 1 <= port <= 65535 and 0 <= frequency <= 1:
                        ranked[port] = max(ranked.get(port, 0), frequency)
                except ValueError:
                    continue
            if ranked:
                top = sorted(ranked, key=lambda p: (-ranked[p], p))[:1000]
                return list(dict.fromkeys([*top, *FALLBACK])), 'nmap_top1000_plus_common'
        except OSError:
            continue
    return list(FALLBACK), 'built_in_common_ports'


def plan(observations, explicit=None):
    if explicit is not None:
        return list(dict.fromkeys(explicit)), 'explicit'
    ports, source = default_ports()
    reported = [o['value'] for o in observations if o.get('kind') == 'reported_port'
                and type(o.get('value')) is int and 1 <= o['value'] <= 65535]
    return list(dict.fromkeys([*reported, *ports])), source + '_plus_reported'
