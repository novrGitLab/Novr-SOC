"""Install a monthly DB-IP Country Lite CSV as an atomically replaced, read-only SQLite index.

Usage: python deploy/server2/deploy_country_index.py /path/to/country.sqlite [--month YYYY-MM]
The data is licensed under CC BY 4.0. Display pages link to https://db-ip.com/.
"""
import argparse
import csv
import gzip
import hashlib
import os
import re
import sqlite3
import tempfile
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path


def build(source, target, edition):
    with closing(sqlite3.connect(target)) as db:
        db.execute("CREATE TABLE metadata(edition TEXT NOT NULL)")
        db.execute("INSERT INTO metadata VALUES (?)", (edition,))
        db.execute("""CREATE TABLE ranges(family INTEGER, start BLOB, finish BLOB, country TEXT,
                    PRIMARY KEY(family,start)) WITHOUT ROWID""")
        ends = {}
        for start, finish, code in csv.reader(source):
            a, b = ip_address(start), ip_address(finish)
            if (a.version != b.version or int(a) > int(b) or int(a) <= ends.get(a.version, -1)
                    or not re.fullmatch("[A-Z]{2}", code)):
                raise ValueError("Invalid or overlapping country range")
            ends[a.version] = int(b)
            db.execute("INSERT INTO ranges VALUES (?,?,?,?)", (a.version, a.packed, b.packed, code))
        if set(ends) != {4, 6}:
            raise ValueError("Both IPv4 and IPv6 data are required")
        count = db.execute("SELECT count(*) FROM ranges").fetchone()[0]
        db.commit()
        return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--month", default=datetime.now(timezone.utc).strftime("%Y-%m"))
    parser.add_argument("--sha1", help="Optional SHA-1 published by DB-IP for the uncompressed CSV")
    args = parser.parse_args()
    if not re.fullmatch(r"20[0-9]{2}-(0[1-9]|1[0-2])", args.month):
        parser.error("Expected YYYY-MM")
    args.destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.destination.parent) as stage:
        compressed = Path(stage, "ranges.gz")
        index = Path(stage, "country.sqlite")
        url = f"https://download.db-ip.com/free/dbip-country-lite-{args.month}.csv.gz"
        request = urllib.request.Request(url, headers={"User-Agent": "CyberNovr-NovrSOC/2.0 (country database update)"})
        with urllib.request.urlopen(request, timeout=90) as response, compressed.open("wb") as out:  # nosec B310
            if response.geturl() != url:
                raise ValueError("Unexpected download redirect")
            while chunk := response.read(65536):
                if out.tell() + len(chunk) > 100_000_000:
                    raise ValueError("Download exceeds size limit")
                out.write(chunk)
        digest = hashlib.sha1(usedforsecurity=False)
        with gzip.open(compressed, 'rb') as raw:
            while part := raw.read(65536):
                if raw.tell() > 160_000_000:
                    raise ValueError('Expanded file exceeds size limit')
                digest.update(part)
        if args.sha1 and digest.hexdigest() != args.sha1.lower():
            raise ValueError("Download checksum mismatch")
        with gzip.open(compressed, "rt", encoding="utf-8", newline="") as source:
            count = build(source, index, args.month)
        if count < 100_000:
            raise ValueError("Incomplete country data")
        index.chmod(0o644)
        os.replace(index, args.destination)
        print(f"DB-IP Country Lite {args.month}: {count} indexed ranges")


if __name__ == "__main__":
    main()
