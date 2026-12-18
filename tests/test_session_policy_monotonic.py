"""Regression for permanent policy reductions and provider isolation."""
import unittest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from models import Base
from core.browser_session import finish_browser_login, constrain_issued_sessions, browser_session_record_valid

class PermanentCeilingTests(unittest.TestCase):
    def test_shortening_then_extension_never_resurrects_session(self):
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        try:
            with Session(engine) as db:
                policy = {"duration_seconds":3600,"offer_remember_me":True,
                          "remember_duration_seconds":86400}
                users = []
                for provider in ("first", "second"):
                    state = {"user":{"auth_source":"oidc","auth_provider_id":provider}}
                    finish_browser_login(state,policy,db=db,remember=True,now=1000)
                    users.append(state["user"])
                constrain_issued_sessions(db,"oidc","first",900,False,86400)
                db.commit()
                constrain_issued_sessions(db,"oidc","first",3600,True,86400)
                db.commit()
                self.assertTrue(browser_session_record_valid(db,users[0],now=1899))
                self.assertFalse(browser_session_record_valid(db,users[0],now=1900))
                self.assertTrue(browser_session_record_valid(db,users[1],now=1900))
        finally:
            engine.dispose()
