import os
import subprocess
import sys
import tempfile
from pathlib import Path


FISSION_INSTALL = Path(os.getenv("FISSION_INSTALL_PATH", "/fission"))
FISSION_BIN = FISSION_INSTALL / 'bin' / 'fission_cli'


def main():
    with tempfile.TemporaryDirectory() as tempdir:
        conts = sys.stdin.buffer.read()
        infile = tempfile.NamedTemporaryFile(dir=tempdir, delete=False)
        infile.write(conts)
        infile.flush()

        decomp = subprocess.run([FISSION_BIN, 'decomp', infile.name, '--all'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tempdir)
        if decomp.returncode != 0:
            print(f'{decomp.stdout.decode()}\n{decomp.stderr.decode()}')
            sys.exit(1)
        infile.close()

        sys.stdout.buffer.write(decomp.stdout)


def version():
    proc = subprocess.run([FISSION_BIN, '--version'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # fission_cli 0.7.0
    output = proc.stdout.decode().strip()
    revision = ''
    version = output.split()[-1]

    print(version)
    print(revision)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--name':
        print('Fission')
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--url':
        print('https://github.com/fission-systems/Fission')
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--version':
        version()
        sys.exit(0)

    main()
