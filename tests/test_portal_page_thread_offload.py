"""ASGI loop responsiveness while PostgreSQL renders the authenticated portal."""
import asyncio
import os
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-more-than-thirty-two-characters")
os.environ.setdefault("ENGINE_API_KEY", "test-engine-api-key-with-more-than-thirty-two-characters")
os.environ.setdefault("APP_ALLOWED_HOSTS", "localhost,127.0.0.1")
os.environ.setdefault("LOCAL_ADMIN_EMAIL", "admin@example.org")
from auth_config import hash_local_admin_password
os.environ.setdefault("LOCAL_ADMIN_PASSWORD_HASH", hash_local_admin_password("correct horse battery staple"))

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import main


class PortalPageThreadOffloadTests(unittest.TestCase):
    def test_postgres_template_and_db_work_does_not_block_asgi_loop(self):
        # The async helper deliberately models a synchronous PostgreSQL/Jinja
        # operation. The HTTP handler must move it to a worker thread.
        page_thread = []
        sentinel = object()

        async def blocking_render(request, db, section):
            page_thread.append(threading.get_ident())
            time.sleep(0.15)
            return sentinel

        async def exercise():
            event_loop_thread = threading.get_ident()
            task = asyncio.create_task(main.read_root(None, object(), "system"))
            await asyncio.sleep(0.03)
            self.assertFalse(task.done(), "ASGI loop blocked by portal SQL/template")
            self.assertIs(await task, sentinel)
            self.assertNotEqual(page_thread[0], event_loop_thread)

        with patch.object(main, "_render_portal_page", new=blocking_render):
            asyncio.run(exercise())

    def test_sqlite_session_retains_legacy_same_thread_behavior(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
        page_thread = []

        async def render_sqlite(request, db, section):
            page_thread.append(threading.get_ident())
            return "SQLite page"

        try:
            async def exercise():
                event_loop_thread = threading.get_ident()
                with Session(engine) as db:
                    self.assertEqual(await main.read_root(None, db, "system"), "SQLite page")
                self.assertEqual(page_thread, [event_loop_thread])

            with patch.object(main, "_render_portal_page", new=render_sqlite):
                asyncio.run(exercise())
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
