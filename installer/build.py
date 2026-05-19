"""
PyInstaller Build Script for NIDS/IPS Platform
Generates a standalone executable for distribution.
"""

import os
import sys
import subprocess

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build():
    """Build the application using PyInstaller."""
    print("=" * 60)
    print("  Building NIDS/IPS Platform Executable")
    print("=" * 60)

    # PyInstaller command
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--name", "NIDS_IPS_Platform",
        "--windowed",  # No console window
        "--onedir",    # Directory bundle (faster startup than onefile)
        "--noconfirm",
        "--clean",

        # Add data files
        "--add-data", f"{os.path.join(PROJECT_ROOT, 'config.json')};.",
        "--add-data", f"{os.path.join(PROJECT_ROOT, 'styles')};styles",
        "--add-data", f"{os.path.join(PROJECT_ROOT, 'data')};data",
        "--add-data", f"{os.path.join(PROJECT_ROOT, 'models')};models",
        "--add-data", f"{os.path.join(PROJECT_ROOT, 'docs')};docs",

        # Hidden imports
        "--hidden-import", "sklearn.ensemble._forest",
        "--hidden-import", "sklearn.tree._classes",
        "--hidden-import", "sklearn.preprocessing._label",
        "--hidden-import", "sklearn.preprocessing._data",
        "--hidden-import", "sklearn.utils._cython_blas",

        # Entry point
        os.path.join(PROJECT_ROOT, "main.py"),
    ]

    print(f"Running: {' '.join(cmd)}")
    subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)

    print()
    print("=" * 60)
    print("[+] Build complete!")
    print(f"    Output: {os.path.join(PROJECT_ROOT, 'dist', 'NIDS_IPS_Platform')}")
    print("=" * 60)


if __name__ == "__main__":
    build()
