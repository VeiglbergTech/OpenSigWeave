"""Single-use pending authentication and browser cookie boundary tests."""
import unittest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from models import Base, PendingBrowserAuthenticationDB
from core.pending_browser_auth import (start_pending_authentication, consume_pending_authentication,
                                       safe_return_path)
class PendingAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.engine=create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.db=Session(self.engine)
        self.secret="s"*48
        self.identity={"auth_source":"local","email":"a@example.org","groups":["signature-admins"]}
    def tearDown(self):
        self.db.close()
        self.engine.dispose()
    def test_consumed_once_and_not_full_session(self):
        browser={}
        start_pending_authentication(browser,self.db,self.identity,self.secret,redirect_path="/admin/system")
        self.assertNotIn("user",browser)
        self.assertEqual(self.db.query(PendingBrowserAuthenticationDB).count(),1)
        csrf=browser["pending_browser_csrf"]
        with self.assertRaises(ValueError):
            consume_pending_authentication(browser,self.db,self.secret,"wrong","remember")
        self.assertEqual(self.db.query(PendingBrowserAuthenticationDB).count(),1)
        ticket=browser["pending_browser_auth"]
        result,path,remember=consume_pending_authentication(browser,self.db,self.secret,csrf,"remember")
        self.assertEqual(result,self.identity)
        self.assertEqual(path,"/admin/system")
        self.assertTrue(remember)
        with self.assertRaises(ValueError):
            consume_pending_authentication({"pending_browser_auth":ticket,"pending_browser_csrf":csrf},
                                           self.db,self.secret,csrf,"standard")
    def test_tampered_ciphertext_fails_closed(self):
        browser = {}
        start_pending_authentication(browser,self.db,self.identity,self.secret)
        row = self.db.query(PendingBrowserAuthenticationDB).one()
        row.sealed_identity = "A" * 100
        self.db.commit()
        with self.assertRaises(ValueError):
            consume_pending_authentication(browser,self.db,self.secret,
                                           browser["pending_browser_csrf"],"standard")
        self.assertNotIn("user",browser)

    def test_replaced_pending_login_cannot_be_consumed(self):
        browser = {}
        start_pending_authentication(browser,self.db,self.identity,self.secret)
        old = dict(browser)
        start_pending_authentication(browser,self.db,self.identity,self.secret)
        with self.assertRaises(ValueError):
            consume_pending_authentication(old,self.db,self.secret,
                                           old["pending_browser_csrf"],"standard")
        self.assertEqual(self.db.query(PendingBrowserAuthenticationDB).count(),1)

    def test_ciphertext_cannot_be_swapped_between_tickets(self):
        first, second = {}, {}
        start_pending_authentication(first,self.db,self.identity,self.secret)
        start_pending_authentication(second,self.db,self.identity,self.secret)
        rows = self.db.query(PendingBrowserAuthenticationDB).all()
        rows[0].sealed_identity, rows[1].sealed_identity = rows[1].sealed_identity, rows[0].sealed_identity
        self.db.commit()
        for browser in (first,second):
            with self.assertRaises(ValueError):
                consume_pending_authentication(browser,self.db,self.secret,
                                               browser["pending_browser_csrf"],"standard")

    def test_open_redirects_rejected(self):
        for url in ("//attacker.example", "/\\attacker", "https://evil.example", "/api/admin", "/admin/#fragment"):
            self.assertEqual(safe_return_path(url),"/")
        self.assertEqual(safe_return_path("/admin/system"),"/admin/system")

if __name__=="__main__":
    unittest.main()
