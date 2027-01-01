import base64
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ZWORD_INSTALL = Path(os.environ.get("ZWORD_INSTALL_PATH", "/zword"))
ZWORD_BIN = ZWORD_INSTALL / "zword"

def main():
    contents = sys.stdin.buffer.read()

    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmpdir:
        workdir = Path(tmpdir)
        infile = workdir / 'input.bin'
        outfile = workdir / 'functions.tsv'
        infile.write_bytes(contents)

        decompile = subprocess.run([ZWORD_BIN, 'sweep-export', infile, '--output', outfile, '--store',workdir / 'store'], stdout=subprocess.PIPE, stderr=subprocess.PIPE,cwd=workdir)
        if decompile.returncode != 0 or not outfile.exists():
            sys.stderr.buffer.write(decompile.stdout)
            sys.stderr.buffer.write(decompile.stderr)
            sys.exit(1)
        
        lines = outfile.read_text(encoding='utf-8').split('\n')
        rows = [line.split('\t',3) for line in lines if line]

        found_code = False
        for row in sorted(rows, key=lambda r: int(r[0],16)):
            address, status, code = row[0], row[1], row[2]
            if not code:
                sys.stdout.buffer.write(f'// {address} [{status}]: no pseudocode\n\n'.encode())
                continue
            found_code = True
            sys.stdout.buffer.write(f'// {address} [{status}]\n'.encode())
            sys.stdout.buffer.write(base64.b64decode(code).rstrip() + b'\n\n')

        if not found_code:
            sys.stderr.write('zword produced no pseudocode\n')
            sys.exit(1)

def version():
    proc = subprocess.run([ZWORD_BIN, '--version'], capture_output=True, text=True, check=True)
    version = proc.stdout.split()[1]
    commit = re.search(r'commit ([0-9a-fA-F]+)', proc.stdout)

    print(version)
    print(commit.group(1) if commit else 'unknown')

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--name':
        print('Zword')
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--version':
        version()
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--url':
        print('https://github.com/sai2fast/zword')
        sys.exit(0)
    main()