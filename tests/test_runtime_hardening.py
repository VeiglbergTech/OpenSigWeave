"""Verify the deployed Compose isolation policy, including negative cases."""
import unittest
from scripts.verify_runtime_hardening import validate_compose


def base():
    return {"services": {"opensigweave": {
        "read_only": True, "cap_drop": ["ALL"],
        "environment": {"DATABASE_URL": "postgresql+psycopg://user:password@postgres:5432/opensigweave"},
        "security_opt": ["no-new-privileges:true"],
        "volumes": [{"type": "volume", "source": "data", "target": "/data/signatures"}],
    }}}


class RuntimeHardeningTests(unittest.TestCase):
    def test_baseline(self):
        validate_compose(base())

    def test_privileged_mode(self):
        obj = base()
        obj["services"]["opensigweave"]["privileged"] = True
        with self.assertRaises(ValueError):
            validate_compose(obj)

    def test_sqlite_or_missing_db_scope_is_rejected(self):
        for value in ("sqlite:///./opensigweave.db", ""):
            with self.subTest(value=value):
                obj = base()
                obj["services"]["opensigweave"]["environment"]["DATABASE_URL"] = value
                with self.assertRaises(ValueError):
                    validate_compose(obj)

    def test_explicit_root_user_is_rejected(self):
        obj = base()
        obj["services"]["opensigweave"]["user"] = "0:0"
        with self.assertRaises(ValueError):
            validate_compose(obj)

    def test_missing_caps(self):
        obj = base()
        obj["services"]["opensigweave"]["cap_drop"] = ["NET_ADMIN"]
        with self.assertRaises(ValueError):
            validate_compose(obj)

    def test_host_docker_socket(self):
        obj = base()
        obj["services"]["opensigweave"]["volumes"].append(
            {"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}
        )
        with self.assertRaises(ValueError):
            validate_compose(obj)

    def test_no_new_privileges_and_read_only(self):
        for key, value in (("read_only", False), ("security_opt", [])):
            with self.subTest(key=key):
                obj = base()
                obj["services"]["opensigweave"][key] = value
                with self.assertRaises(ValueError):
                    validate_compose(obj)


if __name__ == "__main__":
    unittest.main()
