#!/usr/bin/env bash
# S7: dry run of the CI job "Tests with libsecp256k1" (.github/workflows/ci.yml)
# in an Ubuntu 24.04 container, x86_64 as the runner (emulated on arm64 hosts,
# where qemu can crash the linker; linux/arm64 runs the same steps natively).
# The checkout is a clone of the repository's HEAD and of the pinned submodule
# from the read-only mount; uv's Python 3.13 stands in for setup-python. The
# build, install and test commands are the job's own. From the repository root:
#
#   docker run --rm --platform linux/amd64 -v "$PWD":/src:ro ubuntu:24.04 \
#       bash /src/hardening-notes/scratch/s7/ci_backend_dryrun.sh
#
# S9: disabled. The user's rule allows only Python 3.10 ("Interpreters" in
# hardening-notes/README.md), and this dry run bootstraps uv with Ubuntu's python3
# (3.12) and runs uv's Python 3.13. CI's backend job runs on 3.10 since 3b67988; to
# bring this back, install uv from its release binary (checked against the published
# sha256) instead of Ubuntu's python3, and use --python 3.10 (README.md, Environment).
echo "ci_backend_dryrun.sh is disabled: only Python 3.10 may run (hardening-notes/README.md, Interpreters)" >&2
exit 1
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv gcc make git sudo ca-certificates >/dev/null
git config --global --add safe.directory '*'
# the submodule is cloned from the mount, a local path git refuses by default
git config --global protocol.file.allow always

# actions/checkout with submodules: recursive
git clone -q /src /work
cd /work
git config submodule.secp256k1/secp256k1-zkp.url /src/.git/modules/secp256k1/secp256k1-zkp
git submodule update -q --init --recursive
echo "HEAD $(git log --oneline -1)"
echo "submodule $(git -C secp256k1/secp256k1-zkp rev-parse --short HEAD)"

# actions/setup-python with the job's Python version, here from uv (Ubuntu
# 24.04's own python3 is 3.12.3, whose unittest results pytest 9 doesn't break
# into subtests, so it reports no vector strict skips)
python3 -m venv /bootstrap
/bootstrap/bin/pip install -q uv==0.13.12
/bootstrap/bin/uv venv -q --python 3.13 /venv
/bootstrap/bin/uv pip install -q --python /venv/bin/python pip
. /venv/bin/activate
python --version
python -m pip install -q --require-hashes -r constraints-dev.txt
python -m pip install -q --no-deps -e .

echo "== Build and install libsecp256k1"
gcc --version | head -1
make -C secp256k1
sudo install -m 644 "secp256k1/build/libsecp256k1_linux_$(uname -m).so" /usr/local/lib/libsecp256k1.so
sudo ldconfig
ldconfig -p | grep secp256k1
python -c "import ctypes.util; print('find_library:', ctypes.util.find_library('secp256k1'))"

echo "== Tests on libsecp256k1"
EMBIT_REQUIRE_BACKEND=1 pytest -q -rs -k "not test_vectors"
echo "== Vector tests on libsecp256k1"
EMBIT_REQUIRE_BACKEND=1 pytest -q -rs --cov-append tests/tests/test_vectors_*.py | tail -22
echo "== Coverage of the ctypes backend"
coverage report --include="*/util/ctypes_secp256k1.py" --fail-under=75
echo "DRY RUN OK"
