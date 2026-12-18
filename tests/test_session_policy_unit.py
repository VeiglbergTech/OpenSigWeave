"""Session boundary regressions for independent local / external policies."""
import unittest
from unittest.mock import Mock, patch
from core.access_control import session_identity_is_active
from core.browser_session import (finish_browser_login, browser_session_allowed,
                                  read_provider_session_policy)

class BrowserLifetimeTests(unittest.TestCase):
    def test_external_token_ceiling_does_not_limit_new_local_osw_session(self):
        session={"user":{"auth_source":"oidc","auth_provider_id":"authentik",
                 "auth_expires_at":1050,"groups":[]}}
        policy={"duration_seconds":28800,"offer_remember_me":True,
                "remember_duration_seconds":86400}
        finish_browser_login(session, policy, remember=True, now=1000)
        self.assertEqual(session["user"]["session_expires_at"], 87400)
        self.assertNotIn("auth_expires_at", session["user"])
        self.assertTrue(session_identity_is_active(session["user"], now=1051))
        self.assertTrue(browser_session_allowed(session["user"],policy,now=1051))
        self.assertFalse(browser_session_allowed(session["user"],policy,now=87400))

    def test_default_and_extended_policy_boundaries_and_shortening(self):
        p={"duration_seconds":3600,"offer_remember_me":True,"remember_duration_seconds":86400}
        for remembered, expected in ((False,3600),(True,86400)):
            s={"user":{"auth_source":"local","groups":[]}}
            finish_browser_login(s,p,remember=remembered,now=1000)
            self.assertEqual(s["user"]["session_expires_at"],1000+expected)
            self.assertTrue(browser_session_allowed(s["user"],p,now=1000+expected-1))
            self.assertFalse(browser_session_allowed(s["user"],p,now=1000+expected))
            shortened={**p,"duration_seconds":900,"remember_duration_seconds":28800}
            self.assertFalse(browser_session_allowed(s["user"],shortened,
                              now=1000+(28800 if remembered else 900)))
        s={"user":{"auth_source":"local","groups":[]}}
        finish_browser_login(s,p,remember=True,now=1000)
        self.assertFalse(browser_session_allowed(s["user"],{**p,"offer_remember_me":False},now=4600))
        self.assertFalse(browser_session_allowed(s["user"],{**p,"remember_duration_seconds":2592000},now=87400))

    def test_invalid_source_fails_closed(self):
        db=Mock()
        with self.assertRaises(ValueError):
            read_provider_session_policy(db,"oidc",None)
        with self.assertRaises(ValueError):
            read_provider_session_policy(db,"ldap","")
        with self.assertRaises(ValueError):
            read_provider_session_policy(db,"provisioning","a")

if __name__=="__main__":
    unittest.main()
