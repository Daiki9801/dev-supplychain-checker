#!/usr/bin/env python3
"""Run the scanner from a release ZIP on synthetic folders and check the results.

Usage: smoke-release.py <release.zip>
Works below reports/ in this repository. Needs pwsh (or PWSH=<path>), or Windows
PowerShell. The last case ages the comparison data to preview the notice that
readers see after the review period.
"""
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor

if len(sys.argv) != 2:
    sys.exit(__doc__)
repo = pathlib.Path(__file__).resolve().parents[2]
shell = os.environ.get('PWSH') or shutil.which('powershell.exe') or shutil.which('pwsh')
if not shell:
    sys.exit('PowerShell was not found. Set PWSH to its path.')
root = repo / 'reports' / ('release-smoke-' + datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
root.mkdir(parents=True)
for name in ('fresh', 'aged'):
    with zipfile.ZipFile(sys.argv[1]) as package:
        package.extractall(root / name)
old = (datetime.date.today() - datetime.timedelta(days=60)).isoformat()
for path in (root / 'aged' / 'iocs').glob('*.json'):
    data = path.read_bytes().decode('utf-8')
    path.write_bytes(re.sub(r'("(?:lastUpdated|lastReviewed)"\s*:\s*)"\d{4}-\d\d-\d\d"', rf'\g<1>"{old}"', data).encode())


def put(relative, text):
    path = root / 'in' / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


put('clean/sample.js', 'console.log("synthetic");\n')
put('http2/package.json', '{"name":"synthetic","version":"1.0.0","engines":{"node":"22.22.0"}}')
put('http2/.nvmrc', '22.22.0\n')
put('jsonc/setup.sh', 'echo synthetic\n')
put('jsonc/.vscode/tasks.json', '{\n // comment\n "version":"2.0.0",\n "tasks":[{"label":"x","type":"shell","command":"./setup.sh","runOptions":{"runOn":"folderOpen"},},],\n}\n')
(root / 'in' / 'ioc').mkdir()
for path in (repo / 'tests' / 'samples' / 'npm-bad').glob('package*.json'):
    shutil.copyfile(path, root / 'in' / 'ioc' / path.name)

# name, package copy, folder, checks, exit code, category that must be reported
CASES = [
    ('clean', 'fresh', 'clean', 'Recommended', 0, None),
    ('http2', 'fresh', 'http2', 'Http2Shell,ScannerSelf', 1, 'HTTP2SHELL_AFFECTED_VERSION_REFERENCE'),
    ('ioc', 'fresh', 'ioc', 'Recommended', 2, 'KNOWN_COMPROMISED_PACKAGE'),
    ('jsonc', 'fresh', 'jsonc', 'Recommended', 1, 'WORKSPACE_HOOK_FOLDEROPEN_SCRIPT'),
    ('aged', 'aged', 'clean', 'Recommended', 1, 'IOC_DATA_STALE'),
]


def run(case):
    name, copy, folder, checks, code, category = case
    command = [shell, '-NoLogo', '-NoProfile']
    if os.name == 'nt':
        command += ['-ExecutionPolicy', 'Bypass']
    command += ['-File', str(root / copy / 'Scan-DevSupplyChain.ps1'), '-Path', str(root / 'in' / folder), '-Checks', checks,
                '-JsonOut', str(root / (name + '.json')), '-TextOut', str(root / (name + '.txt'))]
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, 'DEV_SUPPLYCHAIN_CHECKER_LANG': 'ja'})
    if not (root / (name + '.json')).is_file():
        return name, ['no report. ' + done.stdout.decode('utf-8', 'replace')[-300:]]
    report = json.loads((root / (name + '.json')).read_text(encoding='utf-8-sig'))
    bad = []
    if done.returncode != code:
        bad.append(f'exit code {done.returncode}, expected {code}')
    if category and category not in {f['category'] for f in report['findings']}:
        bad.append('missing ' + category)
    if not report['scanComplete'] or report['completionStatus'] != 'complete' or report['scanner']['distributionStatus'] != 'complete':
        bad.append('scan or distribution is incomplete')
    if name == 'clean' and not (report['iocData']['releaseReady'] and report['iocData']['currentCount'] == 7):
        bad.append('comparison data is not ready for a release')
    if name == 'http2' and report['http2ShellAssessment']['baselineStatus'] != 'current':
        bad.append('HTTP2Shell baseline is ' + report['http2ShellAssessment']['baselineStatus'])
    return name, bad


failed = False
with ThreadPoolExecutor(3) as pool:
    for name, bad in pool.map(run, CASES):
        failed |= bool(bad)
        print('NG ' if bad else 'OK ', name, '; '.join(bad))
aged = root / 'aged.txt'
if aged.is_file():
    print('\nSummary shown when the data is out of date:')
    print('\n'.join(aged.read_text(encoding='utf-8-sig').splitlines()[:6]))
print('\nReports:', root)
sys.exit(1 if failed else 0)
