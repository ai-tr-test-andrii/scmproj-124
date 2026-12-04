import sqlite3

import pytest

import sql_injection_large as target


@pytest.fixture
def client():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, "
        "password TEXT, role TEXT, status TEXT)"
    )
    conn.execute("INSERT INTO users VALUES (1, 'alice', 'a@x.com', 'pw1', 'user', 'active')")
    conn.execute("INSERT INTO users VALUES (2, 'bob', 'b@x.com', 'pw2', 'admin', 'active')")
    conn.commit()
    target.db_connection = conn
    target.app.config["TESTING"] = True
    with target.app.test_client() as c:
        yield c
    conn.close()
    target.db_connection = None


def test_select_by_id_valid_id_returns_row(client):
    resp = client.get("/vulnerable/user/select_by_id/0", query_string={"id": "1"})
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "alice" in body
    assert "bob" not in body


def test_select_by_id_tautology_injection_is_blocked(client):
    resp = client.get("/vulnerable/user/select_by_id/0", query_string={"id": "1 OR 1=1"})
    body = resp.get_data(as_text=True)
    assert "bob" not in body


def test_select_by_id_union_injection_is_blocked(client):
    payload = "0 UNION SELECT 1, name, sql, 'x', 'y', 'z' FROM sqlite_master"
    resp = client.get("/vulnerable/user/select_by_id/0", query_string={"id": payload})
    body = resp.get_data(as_text=True)
    assert "CREATE TABLE" not in body


def test_select_by_id_stacked_statement_does_not_drop_table(client):
    client.get(
        "/vulnerable/user/select_by_id/0",
        query_string={"id": "1; DROP TABLE users"},
    )
    count = target.db_connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    assert count == 2
