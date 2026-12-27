#!/usr/bin/env python3
"""Compare the file hashes pinned in Scan-DevSupplyChain.ps1 with the files.

Usage: pinned-hashes.py    (read-only; exit code 1 when a hash is out of date)
The hash is SHA-256 of the UTF-8 text without BOM and with LF line endings.
"""
import hashlib
import pathlib
import re
import sys

repo = pathlib.Path(__file__).resolve().parents[2]
scanner = (repo / 'Scan-DevSupplyChain.ps1').read_bytes()
text = scanner.decode('utf-8-sig')
pins = re.findall(r"'([^']+)'=@\{hash='([0-9a-f]{64})'", text)
failed = not scanner.startswith(b'\xef\xbb\xbf')
if failed:
    print('NG  Scan-DevSupplyChain.ps1 has no UTF-8 BOM')
if not pins:
    sys.exit('No pinned hashes were found. The scanner format may have changed.')
for name, pinned in pins:
    data = (repo / name).read_bytes().decode('utf-8-sig').replace('\r\n', '\n').encode()
    actual = hashlib.sha256(data).hexdigest()
    failed |= actual != pinned
    print('OK ' if actual == pinned else 'NG ', name, actual)
sys.exit(1 if failed else 0)
