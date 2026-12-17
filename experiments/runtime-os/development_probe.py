"""Optional capability probes in a disposable development container, not the runtime.

Only synthetic imports; no credentials, mounted socket, production network or data.
Results are evidence, not production dependency changes.
"""
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

candidate, mode = sys.argv[1:3]
wheel = next(Path("/probe").glob("pip-*.whl"))
packages = {
    "alpine": ["apk","add","--no-cache","build-base","openldap-dev","cyrus-sasl-dev","krb5-dev","pkgconf","openssl-dev","libffi-dev","rust","cargo"],
    "fedora-minimal": ["dnf","-y","install","--setopt=install_weak_deps=False","gcc","gcc-c++","make","pkgconf-pkg-config","python3-devel","openldap-devel","cyrus-sasl-devel","krb5-devel","openssl-devel","libffi-devel","rust","cargo"],
    "tumbleweed": ["zypper","--non-interactive","install","--no-recommends","gcc","gcc-c++","make","pkg-config","python315-devel","openldap2-devel","cyrus-sasl-devel","krb5-devel","libopenssl-devel","libffi-devel","rust","cargo"],
    "ubuntu-preflight": ["sh","-ec","apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update && apt-get install -y --no-install-recommends build-essential pkg-config python3.15-dev libldap2-dev libsasl2-dev libkrb5-dev libssl-dev libffi-dev rustc cargo"],
}
def run(argv, env=None, timeout=180):
    try:
        p = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return {"ok":p.returncode == 0, "returncode":p.returncode, "tail":p.stdout[-2200:]}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"ok":False,"error":type(e).__name__}
report = {"candidate":candidate,"mode":mode,"python":sys.version,"features":{}}
if mode == "odbc":
    native = {
        "alpine":["apk","add","--no-cache","unixodbc"],
        "fedora-minimal":["dnf","-y","install","--setopt=install_weak_deps=False","unixODBC"],
        "tumbleweed":["zypper","--non-interactive","install","--no-recommends","unixODBC"],
        "ubuntu-preflight":["sh","-ec","apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update && apt-get install -y --no-install-recommends libodbc2 unixodbc"],
    }
    report["native_odbc"] = run(native[candidate], timeout=480)
    if not report["native_odbc"]["ok"]:
        print(json.dumps(report)); sys.exit(0)
    os.setgroups([]); os.setgid(10001); os.setuid(10001)
    features = {"pyodbc":"pyodbc"}
elif mode == "source":
    report["toolchain"] = run(packages[candidate], timeout=480)
    if not report["toolchain"]["ok"]:
        print(json.dumps(report)); sys.exit(0)
    os.setgroups([]); os.setgid(10001); os.setuid(10001)
    features = {"python-ldap":"ldap","gssapi":"gssapi"}
else:
    features = {"lxml":"lxml.etree","Pillow":"PIL.Image","orjson":"orjson",
                "grpcio":"grpc","uvloop":"uvloop","PyNaCl":"nacl.bindings",
                "psutil":"psutil","pyodbc":"pyodbc","cryptography":"cryptography.hazmat.bindings._rust"}
with tempfile.TemporaryDirectory(prefix="osw-probes-") as directory:
    for package,module in features.items():
        dest = str(Path(directory)/package)
        env = dict(os.environ, PYTHONPATH=str(wheel), HOME=directory,
                   PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK="1",
                   PIP_NO_CACHE_DIR="1")
        mode_args = ["--only-binary=:all:"] if mode in {"wheel","odbc"} else ["--no-binary="+package]
        result = run([sys.executable,"-m","pip","install","--index-url","https://pypi.org/simple","--target",dest,*mode_args,package],env,240)
        if result["ok"]:
            check = "import importlib, importlib.metadata, sys; importlib.import_module(sys.argv[1]); print(importlib.metadata.version(sys.argv[2]))"
            result["import"] = run([sys.executable,"-c",check,module,package],dict(env,PYTHONPATH=dest),60)
            if mode == "odbc" and result["import"]["ok"]:
                result["odbc_manager"] = run([sys.executable,"-c","import pyodbc; print(pyodbc.drivers())"],dict(env,PYTHONPATH=dest),60)
        report["features"][package] = result
print(json.dumps(report,indent=2))
