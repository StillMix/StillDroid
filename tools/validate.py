#!/usr/bin/env python3
"""Validate published project metadata. Does not fetch, build, patch or flash."""
from pathlib import Path
import ast
import hashlib
import json
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def main():
    manifest = ET.parse(ROOT / 'manifests/aosp-pinned.xml').getroot()
    projects = {}
    for node in manifest.findall('project'):
        path = node.get('path', node.get('name'))
        assert path not in projects, f'Duplicate project {path}'
        assert re.fullmatch(r'[0-9a-f]{40}', node.get('revision', '')), path
        projects[path] = node.get('revision')
    assert len(projects) == 1086, 'Unexpected baseline: review manifest changes explicitly'
    for row in json.loads((ROOT / 'patches/series.json').read_text()):
        assert projects[row['project']] == row['base_revision'], row['project']
        patch = ROOT / row['patch']
        assert hashlib.sha256(patch.read_bytes()).hexdigest() == row['sha256'], patch
        assert b'diff --git ' in patch.read_bytes(), patch
    status = json.loads((ROOT / 'devices/a32/BLOCKERS.json').read_text())
    assert status['status'] == 'BLOCKED_NOT_BUILDABLE_NOT_FLASHABLE'
    for p in (ROOT / 'devices/a32/product-template').glob('*.mk.in'):
        data = p.read_text()
        assert '$(error STILLDROID_A32_STAGE1_BLOCKED_VINTF_KERNEL_AVB_FBE)' in data, p
        assert not re.search(r'inherit-product[^\n]*vendor/lineage', data), p
        assert not re.search(r'^\s*PRODUCT_OTA_ENFORCE_VINTF_KERNEL_REQUIREMENTS\s*:?=\s*false', data, re.M), p
        assert not re.search(r'^\s*BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS[^\n]*--flags\s+[123]', data, re.M), p
    skip = {'.git', '.local', '__pycache__'}
    forbidden = {'.img', '.apk', '.apex', '.zip', '.pk8', '.pem', '.jks', '.p12', '.key'}
    count = 0
    for p in ROOT.rglob('*'):
        if not p.is_file() or any(x in skip for x in p.relative_to(ROOT).parts):
            continue
        assert p.suffix not in forbidden, f'Unexpected binary/signing artifact: {p}'
        text = p.read_text(encoding='utf-8')
        private_prefixes = ('/' + 'home' + '/', '/' + 'Users' + '/')
        assert not any(prefix in text for prefix in private_prefixes), f'Private local path in {p}'
        key_markers = ('-----BEGIN ' + 'PRIVATE KEY-----', '-----BEGIN ' + 'RSA PRIVATE KEY-----')
        assert not any(marker in text for marker in key_markers), p
        if p.suffix == '.py':
            ast.parse(text, filename=str(p))
        if p.suffix == '.json':
            json.loads(text)
        if p.suffix == '.xml':
            ET.parse(p)
        count += 1
    print(f'PASS: {len(projects)} pinned projects; patch hashes and A32 guards; {count} text files')


if __name__ == '__main__':
    main()
