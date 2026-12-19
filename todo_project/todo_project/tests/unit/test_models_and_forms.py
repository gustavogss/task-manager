"""Testes unitarios de modelos, hash de senha e formularios.

A aplicacao usa imports absolutos (``from todo_project import ...``) com o
pacote em ``todo_project/todo_project``; por isso o diretorio externo
``todo_project`` precisa entrar no ``sys.path`` antes do primeiro import,
pois os jobs de CI rodam ``unittest discover`` a partir da raiz do repo.
O banco de testes e um SQLite temporario definido via variavel de ambiente
antes de importar a aplicacao, para nunca tocar no ``site.db`` real.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

_OUTER_DIR = Path(__file__).resolve().parents[3]
if str(_OUTER_DIR) not in sys.path:
    sys.path.insert(0, str(_OUTER_DIR))

_TEST_DB = Path(tempfile.mkdtemp(prefix="task-manager-unit-")) / "test.db"
os.environ.setdefault("SQLALCHEMY_DATABASE_URI", f"sqlite:///{_TEST_DB}")
os.environ.setdefault("SECRET_KEY", "unit-test-secret-key")

from todo_project import app, bcrypt, db  # noqa: E402
from todo_project.forms import LoginForm, RegistrationForm, TaskForm  # noqa: E402
from todo_project.models import Task, User, load_user  # noqa: E402

app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)


def make_user(username="alice", password="senha-segura"):
    """Cria um usuario com hash bcrypt de custo baixo (rapido p/ testes)."""
    hashed = bcrypt.generate_password_hash(password, rounds=4).decode("utf-8")
    user = User(username=username, password=hashed)
    db.session.add(user)
    db.session.commit()
    return user


class DatabaseTestCase(unittest.TestCase):
    def setUp(self):
        self.ctx = app.app_context()
        self.ctx.push()
        db.session.remove()
        db.drop_all()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()


class TestUserModel(DatabaseTestCase):
    def test_repr_shows_username(self):
        user = make_user()
        self.assertEqual(repr(user), "User('alice')")

    def test_password_is_stored_hashed_and_verifiable(self):
        user = make_user(password="minha-senha")
        self.assertNotEqual(user.password, "minha-senha")
        self.assertTrue(bcrypt.check_password_hash(user.password, "minha-senha"))
        self.assertFalse(bcrypt.check_password_hash(user.password, "senha-errada"))

    def test_username_must_be_unique(self):
        make_user()
        db.session.add(User(username="alice", password="x" * 60))
        with self.assertRaises(Exception):
            db.session.commit()
        db.session.rollback()

    def test_load_user_returns_user_by_id(self):
        user = make_user()
        loaded = load_user(str(user.id))
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.username, "alice")
        self.assertIsNone(load_user("99999"))


class TestTaskModel(DatabaseTestCase):
    def test_task_belongs_to_author_and_appears_in_relationship(self):
        user = make_user()
        task = Task(content="Estudar DevSecOps", author=user)
        db.session.add(task)
        db.session.commit()

        self.assertEqual(task.user_id, user.id)
        self.assertEqual([t.content for t in user.tasks], ["Estudar DevSecOps"])
        self.assertIsNotNone(task.date_posted)

    def test_task_repr_contains_content_and_author_id(self):
        user = make_user()
        task = Task(content="Revisar pipeline", author=user)
        db.session.add(task)
        db.session.commit()
        self.assertIn("Revisar pipeline", repr(task))
        self.assertIn(str(user.id), repr(task))

    def test_tasks_are_isolated_between_users(self):
        alice = make_user("alice")
        bob = make_user("bob")
        db.session.add(Task(content="Tarefa da Alice", author=alice))
        db.session.add(Task(content="Tarefa do Bob", author=bob))
        db.session.commit()

        self.assertEqual([t.content for t in alice.tasks], ["Tarefa da Alice"])
        self.assertEqual([t.content for t in bob.tasks], ["Tarefa do Bob"])


class TestForms(DatabaseTestCase):
    def test_task_form_requires_content(self):
        with app.test_request_context():
            self.assertFalse(TaskForm(data={"task_name": ""}).validate())
            self.assertTrue(TaskForm(data={"task_name": "Nova tarefa"}).validate())

    def test_registration_rejects_short_username(self):
        with app.test_request_context():
            form = RegistrationForm(
                data={"username": "ab", "password": "123456", "confirm_password": "123456"}
            )
            self.assertFalse(form.validate())
            self.assertIn("username", form.errors)

    def test_registration_rejects_mismatched_passwords(self):
        with app.test_request_context():
            form = RegistrationForm(
                data={
                    "username": "carol",
                    "password": "123456",
                    "confirm_password": "654321",
                }
            )
            self.assertFalse(form.validate())
            self.assertIn("confirm_password", form.errors)

    def test_registration_rejects_existing_username(self):
        make_user("alice")
        with app.test_request_context():
            form = RegistrationForm(
                data={
                    "username": "alice",
                    "password": "123456",
                    "confirm_password": "123456",
                }
            )
            self.assertFalse(form.validate())
            self.assertIn("Username Exists", form.username.errors)

    def test_registration_accepts_valid_data(self):
        with app.test_request_context():
            form = RegistrationForm(
                data={
                    "username": "carol",
                    "password": "123456",
                    "confirm_password": "123456",
                }
            )
            self.assertTrue(form.validate(), form.errors)

    def test_login_form_requires_username_and_password(self):
        with app.test_request_context():
            self.assertFalse(LoginForm(data={"username": "", "password": ""}).validate())
            form = LoginForm(data={"username": "alice", "password": "123456"})
            self.assertTrue(form.validate(), form.errors)


if __name__ == "__main__":
    unittest.main()
