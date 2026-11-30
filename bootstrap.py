"""Install an official Nuclei binary locally without sudo or pip."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import tempfile
from urllib.request import Request, urlopen
import zipfile

ROOT = Path(__file__).resolve().parent


def ensure_templates(binary, update=False):
    import subprocess
    templates = ROOT / ".tools" / "templates"
    if not update and (templates / "http").is_dir():
        return templates
    print("Встановлення / оновлення шаблонів Nuclei…", flush=True)
    subprocess.run([str(binary), "-ut", "-ud", str(templates)], check=True)
    if not (templates / "http").is_dir():
        # Existing Nuclei configurations can keep using the default template path.
        existing = Path.home() / "nuclei-templates"
        if (existing / "http").is_dir():
            print("Використовую локальну копію наявних шаблонів Nuclei.", flush=True)
            shutil.copytree(existing, templates, dirs_exist_ok=True)
        else:
            raise RuntimeError("HTTP-шаблони не встановлено. Перевірте доступ до GitHub і повторіть --update.")
    return templates


def download(url):
    request = Request(url, headers={"User-Agent": "nuclei-launcher", "Accept": "application/octet-stream"})
    with urlopen(request, timeout=120) as response:
        return response.read()


def verify_archive(data, checksums, name):
    expected = None
    for line in checksums.decode().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == name:
            expected = parts[0].lower()
    if expected is None or hashlib.sha256(data).hexdigest() != expected:
        raise RuntimeError("Контрольна сума Nuclei не збігається або відсутня.")


def ensure_nuclei(update=False):
    binary = ROOT / ".tools" / "nuclei"
    if not update:
        if binary.is_file() and os.access(binary, os.X_OK):
            return binary
        installed = shutil.which("nuclei")
        if installed:
            return Path(installed)
    system = {"Linux": "linux", "Darwin": "macOS"}.get(platform.system())
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if not system or not arch:
        raise RuntimeError("Автовстановлення підтримує Linux/macOS x86_64 та ARM64. Встановіть nuclei у PATH.")
    print("Завантаження офіційного Nuclei…", flush=True)
    release = json.loads(download("https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"))
    version = release["tag_name"].removeprefix("v")
    name = f"nuclei_{version}_{system}_{arch}.zip"
    assets = {asset["name"]: asset["browser_download_url"] for asset in release["assets"]}
    checksum_name = f"nuclei_{version}_checksums.txt"
    if name not in assets or checksum_name not in assets:
        raise RuntimeError("Офіційний реліз не містить потрібного архіву чи контрольних сум.")
    data = download(assets[name])
    verify_archive(data, download(assets[checksum_name]), name)
    binary.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        executable = archive.read("nuclei")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=binary.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(executable)
        temporary.chmod(0o755)
        temporary.replace(binary)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return binary
