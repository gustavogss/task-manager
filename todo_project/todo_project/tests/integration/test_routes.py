"""Testes de integracao das rotas Flask com o test client.

Cobrem o fluxo completo documentado no README: cadastro, login, criacao,
listagem, atualizacao e exclusao de tarefas, conta e troca de senha.
Usam SQLite temporario (variavel de ambiente definida antes do import da
aplicacao) e CSRF desabilitado apenas no processo de teste.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

_OUTER_DIR = Path(__file__).resolve().parents[3]
if str(_OUTER_DIR) not in sys.path:
    sys.path.insert(0, str(_OUTER_DIR))

_TEST_DB = Path(tempfile.mkdtemp(prefix="task-manager-integration-")) / "test.db"
os.environ.setdefault("SQLALCHEMY_DATABASE_URI", f"sqlite:///{_TEST_DB}")
os.environ.setdefault("SECRET_KEY", "integration-test-secret-key")

from todo_project import app, bcrypt, db  # noqa: E402
from todo_project.models import Task, User  # noqa: E402

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)


class RoutesTestCase(unittest.TestCase):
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

    # ------------------------------------------------------------- helpers
    def register(self, username="alice", password="senha-segura"):
        return self.client.post(
            "/register",
            data={
                "username": username,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def login(self, username="alice", password="senha-segura"):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=True,
        )

    def create_user_directly(self, username="alice", password="senha-segura"):
        hashed = bcrypt.generate_password_hash(password, rounds=4).decode("utf-8")
        user = User(username=username, password=hashed)
        db.session.add(user)
        db.session.commit()
        return user


class TestPublicRoutes(RoutesTestCase):
    def test_about_page_is_public(self):
        for path in ("/", "/about"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"About", response.data)

    def test_unknown_route_returns_404_page(self):
        response = self.client.get("/rota-que-nao-existe")
        self.assertEqual(response.status_code, 404)

    def test_protected_routes_redirect_to_login(self):
        for path in ("/all_tasks", "/add_task", "/account"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertIn("/login", response.headers["Location"])

    def test_security_headers_present(self):
        response = self.client.get("/")
        self.assertIn("Strict-Transport-Security", response.headers)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")

    def test_login_and_register_pages_render_forms(self):
        self.assertIn(b'name="username"', self.client.get("/login").data)
        register_page = self.client.get("/register")
        self.assertIn(b'name="confirm_password"', register_page.data)


class TestAuthFlow(RoutesTestCase):
    def test_register_creates_user_and_redirects_to_login(self):
        response = self.register()
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Account Created For alice", response.data)
        user = User.query.filter_by(username="alice").first()
        self.assertIsNotNone(user)
        self.assertNotEqual(user.password, "senha-segura")

    def test_register_duplicate_username_is_rejected(self):
        self.register()
        response = self.register()
        self.assertIn(b"Username Exists", response.data)
        self.assertEqual(User.query.filter_by(username="alice").count(), 1)

    def test_login_with_correct_credentials_shows_welcome(self):
        self.create_user_directly()
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Welcome alice!", response.data)

    def test_login_with_wrong_password_is_rejected(self):
        self.create_user_directly()
        response = self.login(password="senha-errada")
        self.assertIn(b"Login Unsuccessful", response.data)
        # Continua sem acesso as rotas protegidas.
        self.assertEqual(self.client.get("/all_tasks").status_code, 302)

    def test_logout_ends_session(self):
        self.create_user_directly()
        self.login()
        self.assertEqual(self.client.get("/all_tasks").status_code, 200)
        self.client.get("/logout")
        response = self.client.get("/all_tasks")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])


class TestTaskFlow(RoutesTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.create_user_directly()
        self.login()

    def add_task(self, content="Estudar para o TJ PB"):
        return self.client.post(
            "/add_task", data={"task_name": content}, follow_redirects=True
        )

    def test_add_task_and_list_it(self):
        response = self.add_task()
        self.assertIn(b"Task Created", response.data)

        listing = self.client.get("/all_tasks")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(b"Estudar para o TJ PB", listing.data)
        self.assertEqual(Task.query.count(), 1)

    def test_empty_task_list_shows_placeholder(self):
        listing = self.client.get("/all_tasks")
        self.assertIn(b"No Tasks to Display", listing.data)

    def test_update_task_content(self):
        self.add_task("Conteudo antigo")
        task = Task.query.first()
        response = self.client.post(
            f"/all_tasks/{task.id}/update_task",
            data={"task_name": "Conteudo novo"},
            follow_redirects=True,
        )
        self.assertIn(b"Task Updated", response.data)
        self.assertEqual(Task.query.first().content, "Conteudo novo")

    def test_delete_task(self):
        self.add_task("Tarefa para apagar")
        task = Task.query.first()
        response = self.client.get(
            f"/all_tasks/{task.id}/delete_task", follow_redirects=True
        )
        self.assertIn(b"Task Deleted", response.data)
        self.assertEqual(Task.query.count(), 0)

    def test_user_only_sees_own_tasks(self):
        other = self.create_user_directly("bob")
        db.session.add(Task(content="Tarefa secreta do Bob", author=other))
        db.session.commit()
        self.add_task("Tarefa da Alice")

        listing = self.client.get("/all_tasks")
        self.assertIn(b"Tarefa da Alice", listing.data)
        self.assertNotIn(b"Tarefa secreta do Bob", listing.data)


class TestAccountFlow(RoutesTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.create_user_directly()
        self.login()

    def test_update_username(self):
        response = self.client.post(
            "/account", data={"username": "alice2"}, follow_redirects=True
        )
        self.assertIn(b"Username Updated Successfully", response.data)
        self.assertIsNotNone(User.query.filter_by(username="alice2").first())

    def test_change_password_then_login_with_new_password(self):
        response = self.client.post(
            "/account/change_password",
            data={"old_password": "senha-segura", "new_password": "nova-senha-123"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Password Changed Successfully", response.data)

        self.client.get("/logout")
        old_login = self.login(password="senha-segura")
        self.assertIn(b"Login Unsuccessful", old_login.data)
        new_login = self.login(password="nova-senha-123")
        self.assertIn(b"Welcome alice!", new_login.data)

    def test_change_password_with_wrong_old_password_is_rejected(self):
        response = self.client.post(
            "/account/change_password",
            data={"old_password": "errada", "new_password": "nova-senha-123"},
        )
        self.assertIn(b"Please Enter Correct Password", response.data)


if __name__ == "__main__":
    unittest.main()
