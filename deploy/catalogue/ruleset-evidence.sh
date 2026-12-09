#!/bin/sh
# READ-ONLY, on the NovrSIEM manager (Server 1, root): every rule id of the INSTALLED ruleset with its level, description,
# file and the file's SHA-256, as JSON on stdout. Used by `app.cli rule-catalogue --ruleset-evidence` when the API's
# manager user has no rules:read permission. Changes nothing.
python3 - <<'PY'
import glob, hashlib, json, re
out = {}
for f in sorted(glob.glob("/var/ossec/ruleset/rules/*.xml") + glob.glob("/var/ossec/etc/rules/*.xml")):
    raw = open(f, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    txt = raw.decode("utf-8", errors="replace")
    for m in re.finditer(r'<rule\s+id="(\d+)"([^>]*)>(.*?)</rule>', txt, re.S):
        lvl = re.search(r'level="(\d+)"', m.group(2))
        desc = re.search(r"<description>(.*?)</description>", m.group(3), re.S)
        out[m.group(1)] = {"level": int(lvl.group(1)) if lvl else None, "file": f.rsplit("/", 1)[1], "sha256": sha,
                           "description": re.sub(r"\s+", " ", desc.group(1)).strip()[:300] if desc else ""}
print(json.dumps(out))
PY
