"""py2app build configuration for MacAdyton.

Usage:
    python setup.py py2app

This produces dist/MacAdyton.app — a self-contained macOS application
that bundles the FastAPI backend plus the pre-built frontend.
"""

from setuptools import setup

APP = ["launcher.py"]
DATA_FILES = []

OPTIONS = {
    "argv_emulation": False,
    "iconfile": "icon.icns",
    "plist": {
        "CFBundleName": "MacAdyton",
        "CFBundleDisplayName": "MacAdyton",
        "CFBundleIdentifier": "com.macadyton.app",
        "CFBundleVersion": "0.1.0",
        "CFBundleShortVersionString": "0.1.0",
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
        "LSUIElement": False,
    },
    "packages": [],
    "includes": [],
    "excludes": [
        "tkinter", "unittest", "email", "html", "http",
        "xml", "pydoc", "doctest", "difflib",
    ],
    "resources": ["backend"],
}

setup(
    name="MacAdyton",
    app=APP,
    data_files=DATA_FILES,
    options={"py2app": OPTIONS},
    setup_requires=["py2app"],
)
