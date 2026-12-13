"""Build ocproxy.exe for 64-bit Windows from the pinned sources.

Same sources and policy patch as the macOS build in bundle.py, plus
ThirdParty/ocproxy-windows.patch, which only matters to Windows: Winsock calls
instead of read/write on sockets, the inherited VPNFD handle and 64-bit pointers
in the lwIP port. ThirdParty/libevent-windows.patch lets libevent 2.1.12 compile
against current mingw-w64 headers. The macOS build applies neither.

Runs in an MSYS2 MINGW64 shell on Windows, or on macOS/Linux with a mingw-w64
cross compiler (on macOS: brew install mingw-w64):

    python3 scripts/build-ocproxy-windows.py OUTPUT.exe [--cc x86_64-w64-mingw32-gcc]
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TP = ROOT / 'ThirdParty'
SOURCES = {
    'ocproxy.tar.gz': 'a617cb9f47e36cb2d68b81f7edf5148646ee6e3374f985763afc5945101fe88c',
    'libevent-2.1.12-stable.tar.gz': '92e6de1be9ec176428fd2367677e61ceffc2ee1cb119035037a27d346b0403bb',
}
PATCHES = ('ocproxy-policy.patch', 'ocproxy-windows.patch')
LIBEVENT_PATCHES = ('libevent-windows.patch',)
# Windows 10 is the supported floor; libevent's own sources otherwise assume XP.
WINDOWS_API = '-D_WIN32_WINNT=0x0A00'
HOST = 'x86_64-w64-mingw32'
INCLUDES = ('src', 'lwip/src', 'lwip/src/include', 'lwip/src/include/ipv4', 'lwip/src/include/ipv6',
            'contrib/ports/unix/include')
# Winsock, adapter list and crypto random for libevent; everything static, no MinGW DLLs.
LIBRARIES = ('-lws2_32', '-liphlpapi', '-ladvapi32')


def run(*command, cwd=None, env=None):
    subprocess.run([str(part) for part in command], cwd=cwd, env=env, check=True, stdout=subprocess.DEVNULL)


def verify(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise RuntimeError('Hash mismatch: ' + path.name)


def default_compiler():
    for name in (HOST + '-gcc', 'gcc'):
        if shutil.which(name):
            return name
    raise RuntimeError('No mingw-w64 compiler found')


def lwip_sources(ocproxy):
    """The same file list bundle.py uses: LWIP_SOURCES from Makefile.am plus the app."""
    block = (ocproxy / 'Makefile.am').read_text().split('LWIP_SOURCES', 1)[1].split('APP_SOURCES', 1)[0]
    return re.findall(r'(?m)^\s*([a-zA-Z0-9_/.]+\.c)\s*\\?\s*$', block) + ['src/ocproxy.c']


def build(output, compiler):
    for name, digest in SOURCES.items():
        verify(TP / name, digest)
    patch = shutil.which('patch') or '/usr/bin/patch'
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        for name in SOURCES:
            # tarfile, not tar: MSYS2 tar reads "C:" in a Windows path as a remote host.
            with tarfile.open(TP / name) as archive:
                archive.extractall(work, filter='data')
        ocproxy = next(work.glob('*ocproxy*'))
        libevent = next(work.glob('libevent-*'))
        for name in PATCHES:
            run(patch, '-p1', '-i', (TP / name).as_posix(), cwd=ocproxy)
        for name in LIBEVENT_PATCHES:
            run(patch, '-p1', '-i', (TP / name).as_posix(), cwd=libevent)

        env = dict(os.environ, CC=compiler, CFLAGS='-O2 ' + WINDOWS_API)
        run('sh', './configure', '--host=' + HOST, '--disable-shared', '--enable-static', '--disable-openssl',
            '--disable-samples', '--disable-libevent-regress', '--disable-dependency-tracking',
            cwd=libevent, env=env)
        run('make', 'include/event2/event-config.h', cwd=libevent, env=env)
        run('make', '-j4', 'libevent.la', cwd=libevent, env=env)

        run(compiler, '-std=gnu99', '-O2', '-DIPv4', WINDOWS_API,
            *['-I' + str(ocproxy / folder) for folder in INCLUDES], '-I' + str(libevent / 'include'),
            *[ocproxy / source for source in lwip_sources(ocproxy)],
            libevent / '.libs/libevent.a', *LIBRARIES, '-static', '-o', output, cwd=ocproxy)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('output', type=Path)
    parser.add_argument('--cc', default=None, help='mingw-w64 C compiler')
    arguments = parser.parse_args()
    build(arguments.output.resolve(), arguments.cc or default_compiler())


if __name__ == '__main__':
    main()
