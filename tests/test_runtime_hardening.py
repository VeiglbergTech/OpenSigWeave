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
        for value in ("0:0", "0:10001", "root", "root:10001", 0):
            with self.subTest(value=value):
                obj = base()
                obj["services"]["opensigweave"]["user"] = value
                with self.assertRaises(ValueError):
                    validate_compose(obj)

    def test_missing_caps(self):
        obj = base()
        obj["services"]["opensigweave"]["cap_drop"] = ["NET_ADMIN"]
        with self.assertRaises(ValueError):
            validate_compose(obj)

    def test_cap_drop_does_not_override_cap_add(self):
        for value in (["SYS_ADMIN"], ["DAC_READ_SEARCH"]):
            with self.subTest(value=value):
                obj = base()
                obj["services"]["opensigweave"]["cap_add"] = value
                with self.assertRaisesRegex(ValueError, "re-add"):
                    validate_compose(obj)

    def test_host_namespace_and_device_bypasses(self):
        for field in ("pid", "network_mode", "ipc", "uts", "userns_mode", "cgroup"):
            with self.subTest(field=field):
                obj = base()
                obj["services"]["opensigweave"][field] = "host"
                with self.assertRaisesRegex(ValueError, "namespace"):
                    validate_compose(obj)
        for field in ("devices", "device_cgroup_rules"):
            with self.subTest(field=field):
                obj = base()
                obj["services"]["opensigweave"][field] = ["/dev/kvm:/dev/kvm"]
                with self.assertRaisesRegex(ValueError, "device"):
                    validate_compose(obj)

    def test_explicit_security_profile_disabling(self):
        for flag in ("seccomp=unconfined", "apparmor=unconfined",
                     "label=disable", "no-new-privileges:false"):
            with self.subTest(flag=flag):
                obj = base()
                obj["services"]["opensigweave"]["security_opt"].append(flag)
                with self.assertRaisesRegex(ValueError, "isolation"):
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
