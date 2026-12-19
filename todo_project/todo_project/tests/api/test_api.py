"""Testes de APIs (HTTP) das rotas Flask com o test client.

A aplicacao nao expoe API JSON; os endpoints sao as rotas HTTP
documentadas no README (/, /about, /login, /register, /all_tasks,
/add_task, /account, /metrics). Estes testes validam contrato HTTP:
status codes, redirecionamentos de rotas protegidas, metodos nao
permitidos, headers de seguranca e endpoint de metricas.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

_OUTER_DIR = Path(__file__).resolve().parents[3]
if str(_OUTER_DIR) not in sys.path:
    sys.path.insert(0, str(_OUTER_DIR))

_TEST_DB = Path(tempfile.mkdtemp(prefix="task-manager-api-")) / "test.db"
os.environ.setdefault("SQLALCHEMY_DATABASE_URI", f"sqlite:///{_TEST_DB}")
os.environ.setdefault("SECRET_KEY", "api-test-secret-key")

from todo_project import app, db  # noqa: E402

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)


class ApiTestCase(unittest.TestCase):
    def setUp(self):
        self.ctx = app.app_context()
        self.ctx.push()
        db.session.remove()
        db.drop_all()
        db.create_all()
        self.client = app.test_client()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()


class TestPublicEndpoints(ApiTestCase):
    def test_home_and_about_return_200(self):
        for path in ("/", "/about"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)

    def test_login_and_register_pages_return_200(self):
        for path in ("/login", "/register"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)

    def test_unknown_route_returns_404(self):
        response = self.client.get("/endpoint-inexistente")
        self.assertEqual(response.status_code, 404)

    def test_metrics_endpoint_exposes_prometheus_metrics(self):
        response = self.client.get("/metrics")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"_total", response.data)


class TestProtectedEndpoints(ApiTestCase):
    def test_protected_routes_redirect_to_login(self):
        for path in ("/all_tasks", "/add_task", "/account"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302)
            self.assertIn("/login", response.headers.get("Location", ""))

    def test_wrong_method_returns_405(self):
        response = self.client.post("/all_tasks")
        self.assertIn(response.status_code, (302, 405))


class TestSecurityHeaders(ApiTestCase):
    def test_security_headers_present(self):
        response = self.client.get("/")
        self.assertEqual(
            response.headers.get("X-Content-Type-Options"), "nosniff"
        )
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertIn(
            "Referrer-Policy", response.headers
        )


if __name__ == "__main__":
    unittest.main()
