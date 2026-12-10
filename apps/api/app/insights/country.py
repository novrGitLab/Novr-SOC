"""Country estimates from a local DB-IP Lite index. No indicator leaves the API."""
from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import closing
from ipaddress import ip_address
from pathlib import Path

log = logging.getLogger(__name__)


def estimate(value, database=None):
    try:
        ip = ip_address(value)
    except ValueError:
        return None
    if not ip.is_global or ip.is_reserved or ip.is_multicast or getattr(ip, "scope_id", None):
        return None
    database = Path(database or os.environ.get("NOVRSOC_TI_COUNTRY_DB", "/run/novrsoc/geo/country.sqlite"))
    if not database.is_file():
        return None
    try:
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
            row = conn.execute("""SELECT finish, country, (SELECT edition FROM metadata) FROM ranges
                                  WHERE family=? AND start<=? ORDER BY start DESC LIMIT 1""", (ip.version, ip.packed)).fetchone()
    except sqlite3.Error:
        log.warning("Could not read the DB-IP country index")
        return None
    if row and ip.packed <= row[0] and row[1] != "ZZ":
        return {"code": row[1], "edition": row[2]}
    return None
