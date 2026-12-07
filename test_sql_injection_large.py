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

from flask import session as flask_session
from flask_wtf.csrf import generate_csrf

import sql_injection_large as target


class UserUpdateV2Test(unittest.TestCase):
    def setUp(self):
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
        conn.execute("INSERT INTO users (id, email) VALUES (1, 'a@example.com')")
        conn.execute("INSERT INTO users (id, email) VALUES (2, 'b@example.com')")
        conn.commit()
        target.db_connection = conn
        # These tests target SQL behaviour; CSRF is covered in CsrfProtectionTest.
        target.app.config["WTF_CSRF_ENABLED"] = False
        self.client = target.app.test_client()

    def tearDown(self):
        target.db_connection.close()
        target.db_connection = None
        target.app.config["WTF_CSRF_ENABLED"] = True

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


class CsrfProtectionTest(unittest.TestCase):
    def setUp(self):
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
        conn.execute("INSERT INTO users (id, email) VALUES (1, 'a@example.com')")
        conn.commit()
        target.db_connection = conn
        target.app.config["WTF_CSRF_ENABLED"] = True
        self.client = target.app.test_client()

    def tearDown(self):
        target.db_connection.close()
        target.db_connection = None

    def _email(self):
        return target.db_connection.execute(
            "SELECT email FROM users WHERE id = 1"
        ).fetchone()[0]

    def _prime_token(self):
        """Create a CSRF token bound to the test client's session."""
        with target.app.test_request_context():
            token = generate_csrf()
            raw = flask_session["csrf_token"]
        with self.client.session_transaction() as sess:
            sess["csrf_token"] = raw
        return token

    def test_post_without_token_is_rejected(self):
        resp = self.client.post(
            "/vulnerable/user/update/2", data={"id": "1", "value": "evil@example.com"}
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self._email(), "a@example.com")

    def test_post_with_invalid_token_is_rejected(self):
        self._prime_token()
        resp = self.client.post(
            "/vulnerable/user/update/2",
            data={"id": "1", "value": "evil@example.com", "csrf_token": "forged"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self._email(), "a@example.com")

    def test_post_with_valid_form_token_succeeds(self):
        token = self._prime_token()
        resp = self.client.post(
            "/vulnerable/user/update/2",
            data={"id": "1", "value": "new@example.com", "csrf_token": token},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._email(), "new@example.com")

    def test_post_with_valid_header_token_succeeds(self):
        token = self._prime_token()
        resp = self.client.post(
            "/vulnerable/user/update/2",
            data={"id": "1", "value": "hdr@example.com"},
            headers={"X-CSRFToken": token},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._email(), "hdr@example.com")


if __name__ == "__main__":
    unittest.main()
