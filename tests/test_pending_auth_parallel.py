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

    def test_concurrent_logout_and_confirmation_leave_no_session(self):
        from sqlalchemy import event as sqlalchemy_event
        from models import BrowserSessionDB, PendingBrowserAuthenticationDB
        from core.browser_session import finish_browser_login
        from core.oidc_logout import correlation_hash, revoke_logout_event

        for confirmation_first in (True, False):
            with self.subTest(confirmation_first=confirmation_first), tempfile.TemporaryDirectory() as directory:
                engine = create_engine("sqlite:///" + str(Path(directory) / "logout.db"),
                                       connect_args={"timeout": 10})
                Base.metadata.create_all(engine)
                browser = {}
                secret = "s" * 48
                subject = correlation_hash("subject")
                identity = {"auth_source":"oidc","auth_provider_id":"first","oidc_subject_hash":subject}
                event = {"jti":correlation_hash("event"),"sub":subject,"sid":None}
                policy = {"duration_seconds":3600,"offer_remember_me":True,"remember_duration_seconds":86400}
                held = threading.Event()
                contender = threading.Event()
                release = threading.Event()
                owner = threading.local()

                @sqlalchemy_event.listens_for(engine, "before_cursor_execute")
                def observe(conn, cursor, statement, parameters, context, executemany):
                    if getattr(owner, "logout", False) and statement.lstrip().upper().startswith("DELETE"):
                        contender.set()

                @sqlalchemy_event.listens_for(engine, "after_cursor_execute")
                def pause_logout(conn, cursor, statement, parameters, context, executemany):
                    if (not confirmation_first and getattr(owner, "logout", False)
                            and statement.lstrip().upper().startswith("DELETE FROM PENDING_BROWSER_AUTHENTICATIONS")):
                        held.set()
                        if not release.wait(5):
                            raise RuntimeError("Confirmation did not reach transaction boundary")

                def confirm():
                    with Session(engine) as db:
                        state = dict(browser)
                        if not confirmation_first:
                            contender.set()
                        try:
                            user, _, remember = consume_pending_authentication(
                                state, db, secret, state["pending_browser_csrf"], "remember", commit=False)
                        except ValueError:
                            return False
                        if confirmation_first:
                            held.set()
                            if not release.wait(5):
                                raise RuntimeError("Logout did not reach transaction boundary")
                        state["user"] = user
                        finish_browser_login(state, policy, db=db, remember=remember)
                        return True

                def logout():
                    owner.logout = True
                    with Session(engine) as db:
                        return revoke_logout_event(db, "first", event)

                try:
                    with Session(engine) as db:
                        start_pending_authentication(browser, db, identity, secret)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        first = pool.submit(confirm if confirmation_first else logout)
                        try:
                            self.assertTrue(held.wait(5))
                            contender.clear()
                            second = pool.submit(logout if confirmation_first else confirm)
                            self.assertTrue(contender.wait(5))
                        finally:
                            release.set()
                        self.assertTrue(first.result(timeout=12))
                        self.assertEqual(second.result(timeout=12), confirmation_first)
                    with Session(engine) as db:
                        self.assertEqual(db.query(BrowserSessionDB).count(), 0)
                        self.assertEqual(db.query(PendingBrowserAuthenticationDB).count(), 0)
                finally:
                    engine.dispose()
