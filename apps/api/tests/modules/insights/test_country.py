import sqlite3

from app.insights.country import estimate


def test_country_uses_local_ranges_and_reports_gaps(tmp_path):
    path = tmp_path / "country.sqlite"
    with sqlite3.connect(path) as db:
        db.executescript("""CREATE TABLE metadata(edition TEXT); INSERT INTO metadata VALUES ('2026-12');
            CREATE TABLE ranges(family INTEGER, start BLOB, finish BLOB, country TEXT, PRIMARY KEY(family,start));
            INSERT INTO ranges VALUES (4, x'c4010000', x'c40100ff', 'MU');
            INSERT INTO ranges VALUES (6, x'20014860000000000000000000000000', x'200148600000000000000000000000ff', 'US');""")
    assert estimate("196.1.0.255", path) == {"code": "MU", "edition": "2026-12"}
    assert estimate("2001:4860::ff", path)["code"] == "US"
    for value in ("196.1.1.0", "196.0.0.255", "127.0.0.1", "ff00::1", "invalid"):
        assert estimate(value, path) is None
    assert estimate("8.8.8.8", tmp_path / "missing") is None
