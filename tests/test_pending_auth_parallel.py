"""Two independent database transactions must not issue from one pending ticket."""
import concurrent.futures
import tempfile
import threading
import unittest
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from models import Base
from core.pending_browser_auth import start_pending_authentication, consume_pending_authentication

class PendingParallelTests(unittest.TestCase):
    def test_two_parallel_consumers_have_exactly_one_winner(self):
        with tempfile.TemporaryDirectory() as directory:
            engine = create_engine("sqlite:///" + str(Path(directory) / "pending.db"),
                                   connect_args={"timeout": 10})
            Base.metadata.create_all(engine)
            secret = "s" * 48
            browser = {}
            try:
                with Session(engine) as db:
                    start_pending_authentication(browser, db, {"auth_source":"local"}, secret)
                barrier = threading.Barrier(2)
                def consume():
                    state = dict(browser)
                    with Session(engine) as db:
                        barrier.wait(timeout=5)
                        try:
                            consume_pending_authentication(state, db, secret,
                                                           state["pending_browser_csrf"], "standard")
                            return True
                        except ValueError:
                            return False
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(pool.map(lambda _: consume(), range(2)))
                self.assertEqual(sorted(results), [False, True])
            finally:
                engine.dispose()
