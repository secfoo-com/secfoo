"""Django test client suite for field/python-django (#319)."""

from __future__ import annotations

import unittest

import app as _app  # noqa: F401 -- configures Django settings
from django.test import Client


class TestDjangoFieldApp(unittest.TestCase):
    def test_routes_and_auth_headers(self) -> None:
        client = Client()
        health = client.get("/health/")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {"status": "ok"})

        item = client.get("/api/items/42/")
        self.assertEqual(item.status_code, 200)
        self.assertEqual(item.json()["item"], {"item": 42})

        authed = client.get("/api/items/43/", HTTP_AUTHORIZATION="Bearer field-token")
        self.assertEqual(authed.status_code, 200)
        self.assertTrue(authed.json()["auth_header"])

        legacy = client.get("/legacy/v1-ok/")
        self.assertEqual(legacy.status_code, 200)
        self.assertEqual(legacy.json()["legacy"], {"slug": "v1-ok"})


if __name__ == "__main__":
    unittest.main()
