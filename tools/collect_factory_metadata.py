#!/usr/bin/env python3
"""Read factory files/AOSP metadata; write evidence only inside this staging area.

No mount, repo operation, build, patch application, or phone access is performed.
"""
from pathlib import Path, PurePosixPath
import datetime
import gzip
import hashlib
import json
import re
import shutil
import struct
import subprocess
import tarfile
import xml.etree.ElementTree as ET
import zlib

import argparse
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--aosp-root', type=Path, required=True)
parser.add_argument('--factory-dir', type=Path, required=True)
parser.add_argument('--work-dir', type=Path, default=Path('.local/a32'))
args = parser.parse_args()
STAGE = args.work_dir.resolve()
STAGE.mkdir(parents=True, exist_ok=True)
AOSP = args.aosp_root.resolve()
FACTORY = args.factory_dir.resolve()
EVIDENCE = STAGE / 'evidence'
LOGS = STAGE / 'logs'
INDEX = []


def write(relative, data, source):
    dest = EVIDENCE / relative
    dest.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    dest.write_bytes(data)
    INDEX.append({'path': str(dest.relative_to(STAGE)), 'source': source,
                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    return dest


def command(label, args):
    result = subprocess.run([str(x) for x in args], capture_output=True)
    (LOGS / (label + '.stdout.txt')).write_bytes(result.stdout)
    (LOGS / (label + '.stderr.txt')).write_bytes(result.stderr)
    (LOGS / (label + '.command.json')).write_text(json.dumps({
        'argv': [str(x) for x in args], 'exit_code': result.returncode,
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}, indent=2))
    return result


def read_ext(image, path):
    result = subprocess.run(['debugfs', '-R', 'cat ' + path, str(image)],
                            capture_output=True)
    return result.stdout


def collect_partition(image, partition):
    for path in ['/build.prop', '/etc/selinux/plat_sepolicy_vers.txt',
                 '/etc/fstab.mt6768', '/etc/fstab.mt6769t',
                 '/etc/vintf/manifest.xml', '/etc/vintf/compatibility_matrix.xml']:
        data = read_ext(image, path)
        if data:
            write('rootfs/' + partition + path, data, str(image) + ':' + path)
    listing = subprocess.run(['debugfs', '-R', 'ls -p /etc/vintf/manifest', str(image)],
                             capture_output=True).stdout.decode(errors='replace')
    write('stock/' + partition + '-vintf-listing.txt', listing,
          str(image) + ':/etc/vintf/manifest')
    for line in listing.splitlines():
        fields = line.split('/')
        if len(fields) > 5 and fields[5].endswith('.xml'):
            name = fields[5]
            if '/' not in name and '..' not in name:
                path = '/etc/vintf/manifest/' + name
                write('rootfs/' + partition + path, read_ext(image, path), str(image) + ':' + path)


def unpack(data):
    if data.startswith(b'\x1f\x8b'):
        return zlib.decompressobj(31).decompress(data)
    if data.startswith(b'\xfd7zXZ'):
        import lzma
        return lzma.decompress(data)
    if data[:4] in (b'\x04\x22\x4d\x18', b'\x02\x21\x4c\x18'):
        return subprocess.check_output(['lz4', '-d', '-c'], input=data,
                                       stderr=subprocess.DEVNULL)
    return data


def collect_ramdisk(data):
    pos = 0
    while pos + 110 <= len(data) and data[pos:pos + 6] in (b'070701', b'070702'):
        header = data[pos:pos + 110]
        size = int(header[54:62], 16)
        namesize = int(header[94:102], 16)
        name = data[pos + 110:pos + 110 + namesize - 1].decode(errors='replace')
        start = (pos + 110 + namesize + 3) & ~3
        payload = data[start:start + size]
        pos = (start + size + 3) & ~3
        if name == 'TRAILER!!!':
            break
        path = PurePosixPath(name)
        if not path.is_absolute() and '..' not in path.parts and path.name.startswith('fstab.'):
            write('stock/ramdisk/' + name, payload, 'factory boot ramdisk:' + name)


def main():
    EVIDENCE.mkdir(exist_ok=True)
    LOGS.mkdir(exist_ok=True)
    vendor = FACTORY / 'a32-stock/vendor.img'
    collect_partition(vendor, 'vendor')
    super_image = FACTORY / 'a32-stock/super.raw.img'
    lp = command('stock-lpdump', [AOSP / 'out/host/linux-x86/bin/lpdump', super_image])
    assert lp.returncode == 0
    # Extract only the small ODM partition, using the measured native lpdump extents.
    section = next(x for x in lp.stdout.decode().split('------------------------')
                   if 'Name: odm\n' in x)
    extents = re.findall(r'(\d+) \.\. (\d+) linear super (\d+)', section)
    assert extents, 'No measured ODM extents'
    odm_data = bytearray()
    with super_image.open('rb') as f:
        for first, last, sector in extents:
            size = (int(last) - int(first) + 1) * 512
            assert size < 32 * 1024 * 1024, 'Unexpected large ODM: refuse extraction'
            f.seek(int(sector) * 512)
            odm_data.extend(f.read(size))
    odm = write('stock/odm.img', bytes(odm_data), str(super_image) + ':odm via logged lpdump extents')
    collect_partition(odm, 'odm')

    with tarfile.open(next(FACTORY.glob('AP_*.tar.md5'))) as tar:
        boot = unpack(tar.extractfile('boot.img.lz4').read())
        assert boot.startswith(b'ANDROID!')
        kernel_size = struct.unpack_from('<I', boot, 8)[0]
        ramdisk_size = struct.unpack_from('<I', boot, 16)[0]
        page = struct.unpack_from('<I', boot, 36)[0]
        version = struct.unpack_from('<I', boot, 40)[0]
        kernel = unpack(boot[page:page + kernel_size])
        release = re.search(rb'Linux version ([0-9][A-Za-z0-9._+\-]*)', kernel)
        info = {'header_version': version, 'boot_header_page_size': page,
                'kernel_size': kernel_size, 'ramdisk_size': ramdisk_size,
                'decompressed_boot_image_size': len(boot),
                'cmdline': boot[64:576].split(b'\0')[0].decode(errors='replace'),
                'kernel_release': release.group(1).decode() if release else None}
        write('stock/boot-header.json', json.dumps(info, indent=2), 'AP boot.img.lz4 parsed header')
        start, end = kernel.find(b'IKCFG_ST'), kernel.find(b'IKCFG_ED')
        if 0 <= start < end:
            config = gzip.decompress(kernel[start + 8:end])
            write('stock/kernel.config', config, 'compiled IKCONFIG embedded in factory boot kernel')
        if release:
            write('stock/kernel.release', release.group(1).decode() + '\n', 'Linux version in factory boot kernel')
        offset = page + ((kernel_size + page - 1) // page) * page
        collect_ramdisk(unpack(boot[offset:offset + ramdisk_size]))
        for name in ['vbmeta.img.lz4', 'vbmeta_system.img.lz4']:
            image = write('stock/' + name[:-4], unpack(tar.extractfile(name).read()), 'factory AP:' + name)
            command('stock-' + name[:-8] + '-info',
                    [AOSP / 'out/host/linux-x86/bin/avbtool', 'info_image', '--image', image])

    product = AOSP / 'out/target/product/vsoc_x86_64_only'
    for partition in ['system', 'system_ext', 'product']:
        base = product / partition / 'etc/vintf'
        if base.exists():
            for f in base.rglob('*.xml'):
                write('rootfs/' + partition + '/etc/vintf/' + str(f.relative_to(base)),
                      f.read_bytes(), str(f) + ' (Cuttlefish-generated metadata; NOT an a32 image)')
    for partition in ['system', 'system_ext', 'product', 'vendor', 'odm', 'apex']:
        (EVIDENCE / 'rootfs' / partition).mkdir(parents=True, exist_ok=True)
    write('artifact-index.json', json.dumps(INDEX, ensure_ascii=False, indent=2), 'collector index')
    print(json.dumps({'factory': str(FACTORY), 'files': len(INDEX), 'stock_kernel': info,
                      'ikconfig_available': (EVIDENCE / 'stock/kernel.config').exists()}, ensure_ascii=False))


if __name__ == '__main__':
    main()
    kernel_config = EVIDENCE / 'stock/kernel.config'
    kernel_release = EVIDENCE / 'stock/kernel.release'
    if not kernel_config.is_file() or not kernel_release.is_file():
        raise SystemExit('BLOCKED: factory kernel release/IKCONFIG missing; refusing to skip kernel checks')
    tool = AOSP / 'out/host/linux-x86/bin/checkvintf'
    cmd = [tool, '--check-compat', '--kernel', str(kernel_release) + ':' + str(kernel_config)]
    for part in ['system', 'system_ext', 'product', 'vendor', 'odm', 'apex']:
        cmd += ['--dirmap', '/' + part + ':' + str(EVIDENCE / 'rootfs' / part)]
    for key, value in [('ro.product.first_api_level', '30'),
                       ('ro.vendor.build.version.sdk', '31'), ('ro.vndk.version', '31')]:
        cmd += ['--property', key + '=' + value]
    result = command('checkvintf', cmd)
    print('Native checkvintf exit:', result.returncode,
          '(diagnostic using Cuttlefish-generated framework metadata, NOT a32 certification)')
    raise SystemExit(result.returncode)
