import unittest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from authlib.jose import jwt, JsonWebKey
from models import Base, BrowserSessionDB
from core.oidc_logout import EVENT, correlation_hash, validate_logout_token, revoke_logout_event

class LogoutTests(unittest.TestCase):
    def test_signature_claims_and_provider_isolation(self):
        key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
        claims = {"iss":"https://idp.example","aud":"osw","iat":1000,
                  "jti":"event1","sub":"subject","events":{EVENT:{}}}
        def signed(c):
            return jwt.encode({"alg":"RS256"},c,key).decode()
        def verify(c):
            return validate_logout_token(signed(c), {"issuer":"https://idp.example"},
                                         key.as_dict(), "osw", now=1000)
        event = verify(claims)
        for change in ({"aud":"other"},{"nonce":"bad"},{"iat":600},{"events":{}},{"iss":"other"}):
            with self.assertRaises(Exception):
                verify(dict(claims,**change))
        engine=create_engine("sqlite://")
        Base.metadata.create_all(engine)
        try:
            with Session(engine) as db:
                for provider in ("first","second"):
                    db.add(BrowserSessionDB(session_hash=correlation_hash(provider),
                        expires_at=2000,auth_source="oidc",auth_provider_id=provider,
                        oidc_subject_hash=event["sub"]))
                db.commit()
                self.assertTrue(revoke_logout_event(db,"first",event,now=1000))
                self.assertFalse(revoke_logout_event(db,"first",event,now=1001))
                self.assertEqual([x.auth_provider_id for x in db.query(BrowserSessionDB)],["second"])
        finally:
            engine.dispose()

    def test_logout_revokes_pending_and_issued_state(self):
        from models import PendingBrowserAuthenticationDB
        from core.pending_browser_auth import start_pending_authentication, consume_pending_authentication
        from core.browser_session import finish_browser_login
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        event = {"jti":correlation_hash("logout"),"sub":correlation_hash("subject"),"sid":None}
        identity = {"auth_source":"oidc","auth_provider_id":"first","oidc_subject_hash":event["sub"]}
        secret = "s"*48
        policy = {"duration_seconds":3600,"offer_remember_me":True,"remember_duration_seconds":86400}
        try:
            with Session(engine) as db:
                pending, confirming = {}, {}
                start_pending_authentication(pending,db,identity,secret)
                start_pending_authentication(confirming,db,identity,secret)
                user, _, remember = consume_pending_authentication(
                    confirming,db,secret,confirming["pending_browser_csrf"],"remember",commit=False)
                confirming["user"] = user
                finish_browser_login(confirming,policy,db=db,remember=remember)
                self.assertEqual(db.query(BrowserSessionDB).count(),1)
                self.assertEqual(db.query(PendingBrowserAuthenticationDB).count(),1)
                self.assertTrue(revoke_logout_event(db,"first",event))
                self.assertEqual(db.query(BrowserSessionDB).count(),0)
                self.assertEqual(db.query(PendingBrowserAuthenticationDB).count(),0)
                with self.assertRaises(ValueError):
                    consume_pending_authentication(pending,db,secret,pending["pending_browser_csrf"],"standard")
        finally:
            engine.dispose()
