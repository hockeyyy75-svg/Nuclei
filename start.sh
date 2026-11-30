#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if ! command -v python3 >/dev/null 2>&1; then
  echo 'Потрібен Python 3.10+. Встановіть python3 через менеджер пакетів ОС.' >&2
  exit 1
fi
exec python3 app.py "$@"
