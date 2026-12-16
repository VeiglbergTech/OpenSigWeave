"""Experimental shell-free startup; preserve migration ordering and fail closed."""
import os
import subprocess
import sys

def main():
    os.umask(0o077)
    subprocess.run([sys.executable, "scripts/startup_migration.py"], check=True)
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True)
    os.execv(sys.executable, [sys.executable, "scripts/web_runtime.py"])

if __name__ == "__main__":
    main()
