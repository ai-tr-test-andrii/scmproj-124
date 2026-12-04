import sqlite3
import sys
import types
import unittest

# The module imports psycopg2 at import time but never uses it for this endpoint;
# stub it if it is not installed.
try:
    import psycopg2  # noqa: F401
except ImportError:
    sys.modules["psycopg2"] = types.ModuleType("psycopg2")

import sql_injection_large as target


class UserUpdateV2Test(unittest.TestCase):
    def setUp(self):
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
        conn.execute("INSERT INTO users (id, email) VALUES (1, 'a@example.com')")
        conn.execute("INSERT INTO users (id, email) VALUES (2, 'b@example.com')")
        conn.commit()
        target.db_connection = conn
        self.client = target.app.test_client()

    def tearDown(self):
        target.db_connection.close()
        target.db_connection = None

    def _emails(self):
        rows = target.db_connection.execute(
            "SELECT id, email FROM users ORDER BY id"
        ).fetchall()
        return dict(rows)

    def test_legitimate_update(self):
        resp = self.client.post(
            "/vulnerable/user/update/2", data={"id": "1", "value": "new@example.com"}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._emails()[1], "new@example.com")
        self.assertEqual(self._emails()[2], "b@example.com")

    def test_quote_injection_in_value_is_stored_literally(self):
        payload = "x' WHERE 1=1; --"
        resp = self.client.post(
            "/vulnerable/user/update/2", data={"id": "1", "value": payload}
        )
        self.assertEqual(resp.status_code, 200)
        emails = self._emails()
        self.assertEqual(emails[1], payload)
        # Other rows must be untouched
        self.assertEqual(emails[2], "b@example.com")

    def test_injection_in_id_does_not_affect_other_rows(self):
        resp = self.client.post(
            "/vulnerable/user/update/2",
            data={"id": "1 OR 1=1", "value": "hacked@example.com"},
        )
        self.assertEqual(resp.status_code, 200)
        emails = self._emails()
        self.assertEqual(emails[1], "a@example.com")
        self.assertEqual(emails[2], "b@example.com")

    def test_stacked_query_not_executed(self):
        payload = "x'; DROP TABLE users; --"
        self.client.post("/vulnerable/user/update/2", data={"id": "1", "value": payload})
        # Table still exists and holds the payload as plain data
        self.assertEqual(self._emails()[1], payload)


if __name__ == "__main__":
    unittest.main()
