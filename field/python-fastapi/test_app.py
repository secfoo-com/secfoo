"""App's own unit tests run under the Secfoo Python probe."""

import unittest

import app as app_mod
from fastapi.testclient import TestClient


class TestFastAPIApp(unittest.TestCase):
    def test_health(self) -> None:
        client = TestClient(app_mod.app)
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"status": "ok"})


if __name__ == "__main__":
    unittest.main()
