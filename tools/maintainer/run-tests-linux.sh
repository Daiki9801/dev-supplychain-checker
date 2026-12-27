#!/bin/bash
# Runs every tests/Test-*.ps1 on Linux with PowerShell 7, four at a time.
# Usage: run-tests-linux.sh [log-folder] [earlier-log-folder]
# Synthetic data only. Some tests need Windows and fail here; compare with an
# earlier run of the unchanged code. Windows CI has the final word.
set -u
repo=$(cd "$(dirname "$0")/../.." && pwd)
log=${1:-$repo/reports/linux-tests-$(date +%Y%m%d-%H%M%S)}
before=${2:-}
pwsh=${PWSH:-$(command -v pwsh)} || { echo 'pwsh was not found. Set PWSH to its path.' >&2; exit 2; }
pwsh=$(readlink -f "$pwsh")
[ -e "$log" ] && { echo "Log folder already exists: $log" >&2; exit 2; }
mkdir -p "$log" || exit 2
log=$(cd "$log" && pwd)
[ -n "$before" ] && { before=$(cd "$before" && pwd) || exit 2; }

# The tests start powershell.exe by name and below SystemRoot, and expect a few
# Windows variables. USERPROFILE is an empty folder, so no real profile is read.
shim=$log/shim
ps=$shim/windows/System32/WindowsPowerShell/v1.0
mkdir -p "$shim/bin" "$ps" "$shim/profile"
printf '#!/bin/sh\nexec "%s" "$@"\n' "$pwsh" > "$shim/bin/powershell.exe"
chmod +x "$shim/bin/powershell.exe"
cp "$shim/bin/powershell.exe" "$ps/powershell.exe"
ln -s "$pwsh" "$shim/bin/pwsh"
export PATH="$shim/bin:$PATH" SystemRoot="$shim/windows" USERPROFILE="$shim/profile" COMPUTERNAME=SYNTH TEMP=/tmp
export POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off LOG="$log"

cd "$repo" || exit 2
printf '%s\0' tests/Test-*.ps1 | xargs -0 -P 4 -I{} bash -c '
  name=$(basename "$1" .ps1)
  timeout 900 pwsh -NoLogo -NoProfile -File "$1" > "$LOG/$name.log" 2>&1
  echo "$name exit=$?" >> "$LOG/summary.unsorted"' _ {}
sort "$log/summary.unsorted" > "$log/summary"
cat "$log/summary"
echo "Logs: $log"
if [ -n "$before" ]; then
  sort "$before/summary" | diff - "$log/summary" && echo 'Same results as the earlier run.' || { echo 'Results differ from the earlier run.'; exit 1; }
fi
