#!/usr/bin/env python3
"""Compare a GitHub release, draft or published, with the prepared files.

Usage: check-release.py <tag> <full commit SHA> <folder with ZIP and SHA256SUMS.txt> <release body file>
Reads GitHub through an authenticated gh; changes nothing there. This accesses
the network, so get approval first (AGENTS.md). A draft is visible only to an
account that can write to the repository.
"""
import hashlib
import json
import pathlib
import subprocess
import sys

if len(sys.argv) != 5:
    sys.exit(__doc__)
tag, commit, folder, body_file = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]), sys.argv[4]
REPO = 'repos/Daiki9801/dev-supplychain-checker'
failed = False


def api(path, check=True):
    done = subprocess.run(['gh', 'api', f'{REPO}/{path}'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode and check:
        sys.exit('gh api failed: ' + done.stderr.decode('utf-8', 'replace').strip())
    return None if done.returncode else json.loads(done.stdout)


def show(label, good, detail=''):
    global failed
    failed |= not good
    print('OK ' if good else 'NG ', label, detail)


def normal(text):
    return text.replace('\r\n', '\n').lstrip('\ufeff').strip()


matches = [r for r in api('releases?per_page=100') if r['tag_name'] == tag]
if len(matches) != 1:
    sys.exit(f'{len(matches)} releases use the tag {tag}. Expected 1.')
release = matches[0]
print('state  ', 'draft' if release['draft'] else 'published ' + release['published_at'], '| updated', release.get('updated_at'))
print('title  ', release['name'])
show('not a pre-release', not release['prerelease'])
if release['draft']:
    show('target commit', release['target_commitish'] == commit, release['target_commitish'])
else:
    ref = api('git/ref/tags/' + tag)['object']
    show('tag commit', ref['sha'] == commit, ref['sha'])
    show('latest release', api('releases/latest')['tag_name'] == tag)
show('main is still this commit', api('commits/main')['sha'] == commit)
show('body', normal(release['body'] or '') == normal(pathlib.Path(body_file).read_text(encoding='utf-8-sig')))
zips = list(folder.glob('*.zip'))
if len(zips) != 1:
    sys.exit(f'{len(zips)} ZIP files in {folder}. Expected 1.')
expected = {p.name: p for p in zips + [folder / 'SHA256SUMS.txt']}
assets = {a['name']: a for a in release['assets']}
show('asset names', set(assets) == set(expected), ', '.join(sorted(assets)))
for name, path in expected.items():
    data = path.read_bytes()
    asset = assets.get(name, {})
    show('asset ' + name, asset.get('size') == len(data) and asset.get('digest') == 'sha256:' + hashlib.sha256(data).hexdigest())
print('Result:', 'NG' if failed else 'OK')
sys.exit(1 if failed else 0)
