"""Ordered SQLite schema migrations tracked via native PRAGMA user_version."""

MIGRATIONS = (
    (1, "CREATE INDEX IF NOT EXISTS idx_intel_cat_created ON intel(category, created)"),
)


def migrate(db):
    current = db.execute('PRAGMA user_version').fetchone()[0]
    for version, sql in MIGRATIONS:
        if version <= current:
            continue
        with db:
            db.executescript(sql)
            db.execute(f'PRAGMA user_version = {int(version)}')
        current = version
    return current
