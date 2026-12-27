#!/usr/bin/env python3
"""Build the release ZIP and SHA256SUMS.txt from one commit and verify them.

Usage: build-release.py <commit> <new output folder>
Makes no network calls and never overwrites a file. Releases are not created.
"""
import hashlib
import pathlib
import re
import subprocess
import sys
import zipfile

if len(sys.argv) != 3:
    sys.exit(__doc__)
repo = pathlib.Path(__file__).resolve().parents[2]
out = pathlib.Path(sys.argv[2]).resolve()


def git(*args):
    return subprocess.run(['git', '-C', str(repo), *args], check=True, stdout=subprocess.PIPE).stdout


commit = git('rev-parse', '--verify', sys.argv[1] + '^{commit}').decode().strip()
scanner = git('show', commit + ':Scan-DevSupplyChain.ps1')
version = re.search(r"\$script:ScannerVersion\s*=\s*'([0-9.]+)'", scanner.decode('utf-8-sig')).group(1)
name = f'dev-supplychain-checker-{version}-{commit[:7]}.zip'
out.mkdir(parents=True)
archive = ['-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=zip', commit]
data = git(*archive)
problems = []
if data != git(*archive):
    problems.append('two builds of the same commit differ')
with open(out / name, 'xb') as handle:
    handle.write(data)

secret_name = re.compile(r'(^|/)(\.env[^/]*|id_rsa[^/]*|id_ed25519[^/]*|credentials(\.json)?|auth\.json|token\.txt|\.npmrc|\.pypirc)$|\.(pem|key|pfx|p12|token)$', re.I)
secret_text = re.compile(rb'gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|npm_[A-Za-z0-9]{36}|BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY')
tracked = git('ls-tree', '-r', '-z', '--name-only', commit).decode().split('\0')[:-1]
with zipfile.ZipFile(out / name) as package:
    files = [n for n in package.namelist() if not n.endswith('/')]
    if package.testzip() is not None:
        problems.append('the ZIP is damaged')
    for path in files:
        content = package.read(path)
        if path not in tracked:
            problems.append('not in the commit: ' + path)
            continue
        stored = git('show', f'{commit}:{path}')
        if path.endswith('.bat'):
            if content.replace(b'\r\n', b'\n') != stored or content.count(b'\n') != content.count(b'\r\n'):
                problems.append('BAT content or CRLF line endings are wrong: ' + path)
        elif content != stored:
            problems.append('differs from the commit: ' + path)
        if secret_name.search(path) or secret_text.search(content):
            problems.append('looks like a secret: ' + path)
if not scanner.startswith(b'\xef\xbb\xbf'):
    problems.append('Scan-DevSupplyChain.ps1 has no UTF-8 BOM')
samples = sorted(n for n in files if n.startswith('tests/samples/'))
if samples != ['tests/samples/README.md', 'tests/samples/manifest.json']:
    problems.append('unexpected tests/samples content: ' + ', '.join(samples))
for path in ('run-checker.bat', 'README.md', 'LICENSE'):
    if path not in files:
        problems.append('missing: ' + path)

digest = hashlib.sha256(data).hexdigest()
with open(out / 'SHA256SUMS.txt', 'x', newline='\n') as handle:
    handle.write(f'{digest}  {name}\n')
print('commit ', commit)
print('version', version)
print('zip    ', name)
print('size   ', f'{len(data):,} bytes, {len(files)} files')
print('sha256 ', digest)
print('left out of the ZIP, except tests/samples:', [n for n in tracked if n not in files and not n.startswith('tests/samples/')])
for problem in problems:
    print('NG ', problem)
print('Result:', 'NG - do not use this ZIP' if problems else 'OK')
sys.exit(1 if problems else 0)
