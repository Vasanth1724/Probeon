"""
Builds the clean package you upload to the Chrome Web Store.

Run from the extension folder:    python build_store_zip.py

What it does:
  - refuses to build if the server address is not https (a localhost build must never ship)
  - refuses to build if data/lists.json is missing (generate it with tools/build_local_lists.py)
  - removes 127.0.0.1 / localhost from the permissions
  - leaves out tests, node_modules, dev scripts and system files
Output: ../probeon-store-<version>.zip
"""
import json
import os
import re
import sys
import zipfile

EXCLUDE_DIRS = {"tests", "node_modules", ".git", "__pycache__"}
EXCLUDE_FILES = {".DS_Store", "package.json", "package-lock.json", "build_store_zip.py"}


def fail(msg):
    sys.exit("STOP: " + msg)


manifest = json.load(open("manifest.json"))
version = manifest["version"]

api = re.search(r'const API_BASE = "([^"]+)"', open("background.js").read())
if not api:
    fail("could not find API_BASE in background.js")
api = api.group(1)
if not api.startswith("https://") or "localhost" in api or "127.0.0.1" in api:
    fail(f'API_BASE is "{api}". The store build must point at your https server.')

if not os.path.exists("data/lists.json"):
    fail("data/lists.json is missing. Run: python tools/build_local_lists.py ../extension/data/lists.json (from backend)")
for icon in manifest["icons"].values():
    if not os.path.exists(icon):
        fail(f"icon file missing: {icon}")

host_perms = [p for p in manifest["host_permissions"] if "127.0.0.1" not in p and "localhost" not in p]
if not any(p.startswith(api.rstrip("/")) for p in host_perms):
    fail("the manifest does not allow your server address in host_permissions")
manifest["host_permissions"] = host_perms

out = f"../probeon-store-{version}.zip"
count = 0
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("manifest.json", json.dumps(manifest, indent=2))
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for f in files:
            path = os.path.join(root, f)
            if f in EXCLUDE_FILES or f == "manifest.json" or f.endswith(".pyc"):
                continue
            z.write(path, os.path.relpath(path, "."))
            count += 1
size_kb = os.path.getsize(out) / 1024
print(f"Built {out}: {count + 1} files, {size_kb:.0f} KB, server {api}")
print("Host permissions in this build:", host_perms)
