"""Testes funcionais (Selenium) do fluxo real no navegador.

O job de CI nao sobe a aplicacao antes dos testes, entao esta suite sobe o
proprio servidor Flask em thread, numa porta efemera, com banco SQLite
temporario, e dirige um Chrome headless (Selenium Manager resolve o driver).
Cobre: pagina publica, login com usuario semeado, criacao de tarefa pelo
formulario e conferencia na listagem, e logout.
"""

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_OUTER_DIR = Path(__file__).resolve().parents[3]
if str(_OUTER_DIR) not in sys.path:
    sys.path.insert(0, str(_OUTER_DIR))

_TEST_DB = Path(tempfile.mkdtemp(prefix="task-manager-functional-")) / "test.db"
os.environ.setdefault("SQLALCHEMY_DATABASE_URI", f"sqlite:///{_TEST_DB}")
os.environ.setdefault("SECRET_KEY", "functional-test-secret-key")

from todo_project import app, bcrypt, db  # noqa: E402
from todo_project.models import User  # noqa: E402

app.config.update(TESTING=True)

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as ec
    from selenium.webdriver.support.ui import WebDriverWait
except ImportError:  # pragma: no cover - CI instala o selenium
    webdriver = None


@unittest.skipIf(webdriver is None, "selenium nao instalado")
class TestBrowserFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server

        with app.app_context():
            db.session.remove()
            db.drop_all()
            db.create_all()
            hashed = bcrypt.generate_password_hash(
                "senha-segura", rounds=4
            ).decode("utf-8")
            db.session.add(User(username="alice", password=hashed))
            db.session.commit()

        cls.server = make_server("127.0.0.1", 0, app, threaded=True)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

        options = Options()
        if os.getenv("HEADLESS", "true").lower() != "false":
            options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--window-size=1280,900")
        cls.driver = webdriver.Chrome(options=options)
        cls.wait = WebDriverWait(cls.driver, 15)

    @classmethod
    def tearDownClass(cls):
        driver = getattr(cls, "driver", None)
        if driver is not None:
            driver.quit()
        server = getattr(cls, "server", None)
        if server is not None:
            server.shutdown()

    def test_full_user_journey(self):
        driver, wait = self.driver, self.wait

        # Pagina publica inicial.
        driver.get(f"{self.base_url}/")
        self.assertIn("Task Manager", driver.page_source)
        self.assertIn("About", driver.page_source)

        # Rota protegida sem login cai na tela de login.
        driver.get(f"{self.base_url}/all_tasks")
        wait.until(ec.presence_of_element_located((By.NAME, "username")))
        self.assertIn("/login", driver.current_url)

        # Login com o usuario semeado.
        driver.find_element(By.NAME, "username").send_keys("alice")
        driver.find_element(By.NAME, "password").send_keys("senha-segura")
        driver.find_element(By.NAME, "submit").click()
        wait.until(ec.text_to_be_present_in_element((By.TAG_NAME, "body"), "Welcome alice!"))

        # Criacao de tarefa pelo formulario.
        driver.get(f"{self.base_url}/add_task")
        field = wait.until(ec.presence_of_element_located((By.NAME, "task_name")))
        field.send_keys("Tarefa criada pelo Selenium")
        driver.find_element(By.NAME, "submit").click()
        wait.until(
            ec.text_to_be_present_in_element((By.TAG_NAME, "body"), "Task Created")
        )

        # A tarefa aparece na listagem.
        driver.get(f"{self.base_url}/all_tasks")
        wait.until(
            ec.text_to_be_present_in_element(
                (By.TAG_NAME, "body"), "Tarefa criada pelo Selenium"
            )
        )

        # Logout volta a exigir login.
        driver.get(f"{self.base_url}/logout")
        driver.get(f"{self.base_url}/all_tasks")
        wait.until(ec.presence_of_element_located((By.NAME, "username")))
        self.assertIn("/login", driver.current_url)


if __name__ == "__main__":
    unittest.main()
