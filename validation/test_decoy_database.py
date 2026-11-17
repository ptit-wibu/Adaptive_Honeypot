"""Tests for the bounded SQL simulation and persistent decoy dataset."""
import csv
import io
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from config.decoy_world import decoy_world
from deception.decoy_database import DecoyDatabase
from deception.sql_deception import SqlDeception


@pytest.fixture
def db(tmp_path):
    return DecoyDatabase(decoy_world, tmp_path / 'decoy.sqlite3')


def test_metadata_and_sql_queries_match_actual_rows(db):
    sql = SqlDeception(db)
    metadata = {item['table_name']: item['table_rows'] for item in db.table_metadata()}
    for table, count in metadata.items():
        assert count == db.row_count(table) == len(db.config['tables'][table]['rows'])
        assert len(db.column_metadata(table)) == len(db.config['tables'][table]['columns'])
        result = sql.respond(f'SELECT * FROM {table} LIMIT 2 OFFSET 1')
        assert result.status_code == 200
        assert result.body['data'] == db.read_rows(table, limit=2, offset=1)
        assert result.record_count == len(result.body['data'])
        assert result.sensitive == (db.is_sensitive(table) and bool(result.record_count))
    assert [row['table_name'] for row in sql.respond('SHOW TABLES').body['data']] == list(metadata)
    assert sql.respond("SELECT table_name,table_rows FROM information_schema.tables WHERE table_schema=database()").body['data'] == [{k: item[k] for k in ('table_name', 'table_rows')} for item in db.table_metadata()]
    assert sql.respond("SELECT column_name FROM information_schema.columns WHERE table_name='tbl_customers'").status_code == 200
    assert sql.respond("' UNION SELECT company_name,contact_email FROM tbl_customers -- ").body['data'] == db.read_rows('tbl_customers', ['company_name', 'contact_email'])


@pytest.mark.parametrize('payload', [
    'DELETE FROM tbl_customers',
    'SELECT * FROM tbl_customers; DROP TABLE tbl_customers',
    'SELECT * FROM tbl_customers WHERE 1=1',
    'SELECT * FROM tbl_customers JOIN tbl_customer_orders ON 1=1',
    'SELECT sqlite_version() FROM tbl_customers',
    'SELECT * FROM sqlite_master',
    'SELECT * FROM tbl_customers /* comment */',
    'SELECT * FROM tbl_customers LIMIT 1; UPDATE tbl_customers SET company_name=\'x\'',
])
def test_unsupported_queries_cannot_write(db, payload):
    before = db.read_rows('tbl_customers')
    result = SqlDeception(db).respond(payload)
    assert result.status_code == 500
    assert db.read_rows('tbl_customers') == before


def test_csv_and_dump_restore_same_dataset(db):
    restored = sqlite3.connect(':memory:')
    restored.row_factory = sqlite3.Row
    restored.executescript(db.sql_dump().decode('utf-8'))
    for table in db.config['tables']:
        rows = db.read_rows(table, limit=10000)
        dumped = [dict(row) for row in restored.execute(f'SELECT * FROM "{table}" ORDER BY rowid')]
        assert dumped == rows
        csv_rows = list(csv.DictReader(io.StringIO(db.export_csv(table).decode('utf-8'))))
        assert csv_rows == [{k: '' if v is None else str(v) for k, v in row.items()} for row in rows]
    restored.close()


def test_restart_and_concurrent_initialization(tmp_path):
    path = tmp_path / 'shared.sqlite3'
    with ThreadPoolExecutor(max_workers=8) as pool:
        instances = list(pool.map(lambda _: DecoyDatabase(decoy_world, path), range(16)))
    assert len({instance.fingerprint for instance in instances}) == 1
    assert all(instance.read_rows('tbl_customers') == instances[0].read_rows('tbl_customers') for instance in instances)
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE tbl_customers SET company_name='retained' WHERE customer_id=1")
    assert DecoyDatabase(decoy_world, path).read_rows('tbl_customers')[0]['company_name'] == 'retained'


def test_refuses_existing_unowned_database(tmp_path):
    path = tmp_path / 'events.sqlite3'
    with sqlite3.connect(path) as conn:
        conn.execute('CREATE TABLE events (id INTEGER)')
    with pytest.raises(ValueError, match='non-decoy'):
        DecoyDatabase(decoy_world, path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [('events',)]


def test_changed_configuration_reseeds_atomically(tmp_path):
    class ChangedWorld:
        def value(self, key, **variables):
            value = decoy_world.value(key, **variables)
            if key == 'decoy_database':
                value['tables']['tbl_customers']['rows'][0]['company_name'] = 'New configured value'
            return value

    path = tmp_path / 'changing.sqlite3'
    original = DecoyDatabase(decoy_world, path)
    changed = DecoyDatabase(ChangedWorld(), path)
    assert changed.fingerprint != original.fingerprint
    assert changed.read_rows('tbl_customers')[0]['company_name'] == 'New configured value'
    assert changed.row_count('tbl_customers') == original.row_count('tbl_customers')
