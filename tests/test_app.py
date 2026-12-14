import os
import sqlite3
import tempfile
import unittest

from werkzeug.security import generate_password_hash

from app import create_app


class HospitalAppTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "DATABASE": self.db_path,
            }
        )
        self.client = self.app.test_client()
        self.client.get("/login")
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (
                    "admin",
                    generate_password_hash("correct-horse-battery", method="pbkdf2:sha256:600000"),
                    "admin",
                ),
            )

    def tearDown(self):
        self.temp_dir.cleanup()

    def token(self, response):
        import re

        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def login(self):
        response = self.client.get("/login")
        response = self.client.post(
            "/login",
            data={
                "csrf_token": self.token(response),
                "username": "admin",
                "password": "correct-horse-battery",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

    def test_staff_login_patient_and_appointment_workflow(self):
        self.login()
        response = self.client.get("/patients/new")
        response = self.client.post(
            "/patients/new",
            data={
                "csrf_token": self.token(response),
                "first_name": "Ari",
                "last_name": "Example",
                "date_of_birth": "1990-01-02",
                "sex": "unknown",
                "phone": "555-0100",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Ari Example", response.data)

        response = self.client.get("/appointments/new")
        response = self.client.post(
            "/appointments/new",
            data={
                "csrf_token": self.token(response),
                "patient_id": "1",
                "appointment_at": "2030-01-02T10:30",
                "reason": "Consultation",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Consultation", response.data)

        response = self.client.get("/patients/1")
        response = self.client.post(
            "/appointments/1/encounter",
            data={
                "csrf_token": self.token(response),
                "summary": "Patient seen and examined.",
                "diagnosis": "Example diagnosis",
                "plan": "Follow up as needed.",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Patient seen and examined.", response.data)

        response = self.client.get("/billing")
        response = self.client.post(
            "/billing",
            data={
                "csrf_token": self.token(response),
                "patient_id": "1",
                "description": "Consultation fee",
                "amount": "125.50",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"125.50", response.data)
        response = self.client.post(
            "/billing/1/paid",
            data={"csrf_token": self.token(response)},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"paid", response.data)

    def test_protected_post_requires_csrf_token(self):
        self.login()
        response = self.client.post("/patients/new", data={"first_name": "No token"})
        self.assertEqual(response.status_code, 400)

    def test_role_cannot_access_billing(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (
                    "frontdesk",
                    generate_password_hash("long-enough-password", method="pbkdf2:sha256:600000"),
                    "receptionist",
                ),
            )
        response = self.client.get("/login")
        self.client.post(
            "/login",
            data={
                "csrf_token": self.token(response),
                "username": "frontdesk",
                "password": "long-enough-password",
            },
        )
        self.assertEqual(self.client.get("/billing").status_code, 403)


if __name__ == "__main__":
    unittest.main()
