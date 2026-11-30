"""Optional installed Nmap service fingerprinting on already observed open ports."""
import shutil
import subprocess
import xml.etree.ElementTree as ET


def scan_services(ip, ports, folder, rate, deadline=300):
    if not ports:
        return {"status": "no_data", "services": []}
    binary = shutil.which("nmap")
    if not binary:
        return {"status": "skipped", "reason": "nmap_not_installed", "services": []}
    output = folder / "nmap.xml"
    command = [binary, "-sT", "-sV", "--version-light", "-Pn", "-n",
               "--max-retries", "1", "--max-rate", str(rate),
               "--host-timeout", f"{deadline}s", "-p", ",".join(map(str, ports)),
               "-oX", str(output)]
    if ip.version == 6:
        command.append("-6")
    command.append(str(ip))
    result = {"status": "error", "command": command, "services": []}
    try:
        with (folder / "nmap.log").open("w", encoding="utf-8") as log:
            process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=deadline + 5)
        result["exit_code"] = process.returncode
        if process.returncode != 0 or not output.exists():
            return dict(result, reason="nmap_failed")
        if output.stat().st_size > 20 * 1024 * 1024:
            return dict(result, reason="output_too_large")
        root = ET.parse(output).getroot()
        for host in root.findall("host"):
            if str(ip) not in [a.get("addr") for a in host.findall("address")]:
                continue
            for port in host.findall("ports/port"):
                state, service = port.find("state"), port.find("service")
                if state is not None and state.get("state") == "open" and service is not None:
                    result["services"].append({"port": int(port.get("portid")),
                        "transport": port.get("protocol"), **service.attrib,
                        "cpe": [c.text for c in service.findall("cpe")]})
        finished = root.find("runstats/finished")
        if finished is None or finished.get("exit") != "success" or not result["services"]:
            return dict(result, status="partial", reason="incomplete_service_detection")
        return dict(result, status="ok")
    except subprocess.TimeoutExpired:
        return dict(result, reason="deadline_exceeded")
    except (OSError, ET.ParseError, ValueError):
        return dict(result, reason="execution_or_xml_error")
