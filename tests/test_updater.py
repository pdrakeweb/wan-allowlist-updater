"""Unit tests for updater.py (stdlib unittest, no network).

Run: python3 -m unittest discover -s tests -v
"""
import base64
import hashlib
import os
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import updater  # noqa: E402

WAN1 = ["Armstrong"]
WAN2 = ["T-Mobile"]
STATE = {"wan1_cidr": "203.0.113.0/24", "wan2_ip": None}


class DecideTests(unittest.TestCase):
    def test_egress_inside_wan1_block_no_change(self):
        new, changed, _ = updater.decide(STATE, "203.0.113.55", "Armstrong", WAN1, WAN2)
        self.assertFalse(changed)
        self.assertEqual(new, STATE)

    def test_wan1_move_shifts_block(self):
        new, changed, reason = updater.decide(
            STATE, "198.51.100.77", "Armstrong Cable", WAN1, WAN2
        )
        self.assertTrue(changed)
        self.assertEqual(new["wan1_cidr"], "198.51.100.0/24")
        self.assertIn("198.51.100.0/24", reason)

    def test_wan1_isp_match_is_case_insensitive(self):
        _, changed, _ = updater.decide(STATE, "198.51.100.1", "ARMSTRONG", WAN1, WAN2)
        self.assertTrue(changed)

    def test_wan2_learns_slash32_and_keeps_wan1(self):
        new, changed, _ = updater.decide(STATE, "192.0.2.9", "T-Mobile USA", WAN1, WAN2)
        self.assertTrue(changed)
        self.assertEqual(new["wan2_ip"], "192.0.2.9")
        self.assertEqual(new["wan1_cidr"], "203.0.113.0/24")

    def test_wan2_match_ignores_punctuation(self):
        for isp in ("TMobile", "T Mobile", "t-mobile"):
            new, changed, _ = updater.decide(STATE, "192.0.2.9", isp, WAN1, WAN2)
            self.assertTrue(changed, isp)
            self.assertEqual(new["wan2_ip"], "192.0.2.9")

    def test_wan2_unchanged_no_change(self):
        state = {"wan1_cidr": "203.0.113.0/24", "wan2_ip": "192.0.2.9"}
        _, changed, _ = updater.decide(state, "192.0.2.9", "T-Mobile", WAN1, WAN2)
        self.assertFalse(changed)

    def test_unknown_isp_records_slash32_with_warning(self):
        new, changed, reason = updater.decide(STATE, "192.0.2.9", "Some ISP", WAN1, WAN2)
        self.assertTrue(changed)
        self.assertEqual(new["wan2_ip"], "192.0.2.9")
        self.assertEqual(new["wan1_cidr"], "203.0.113.0/24")
        self.assertIn("WARNING", reason)

    def test_unknown_isp_empty_string(self):
        new, changed, reason = updater.decide(STATE, "192.0.2.9", "", WAN1, WAN2)
        self.assertTrue(changed)
        self.assertIn("WARNING", reason)

    def test_no_initial_wan1_block_learned_from_wan1_isp(self):
        state = {"wan1_cidr": None, "wan2_ip": None}
        new, changed, _ = updater.decide(state, "203.0.113.8", "Armstrong", WAN1, WAN2)
        self.assertTrue(changed)
        self.assertEqual(new["wan1_cidr"], "203.0.113.0/24")

    def test_custom_prefix_len(self):
        new, _, _ = updater.decide(
            STATE, "198.51.100.77", "Armstrong", WAN1, WAN2, wan1_prefix_len=32
        )
        self.assertEqual(new["wan1_cidr"], "198.51.100.77/32")

    def test_multiple_substrings(self):
        new, changed, _ = updater.decide(
            STATE, "198.51.100.1", "Other Cable Co", ["Armstrong", "Other Cable"], WAN2
        )
        self.assertTrue(changed)
        self.assertEqual(new["wan1_cidr"], "198.51.100.0/24")

    def test_invalid_egress_raises(self):
        with self.assertRaises(ValueError):
            updater.decide(STATE, "not-an-ip", "Armstrong", WAN1, WAN2)


class RuleReplacementTests(unittest.TestCase):
    TCP, UDP = [53, 853], [53]

    def existing(self):
        return [
            {  # SSH rule: must be preserved verbatim
                "protocol": "6",
                "source": "0.0.0.0/0",
                "sourceType": "CIDR_BLOCK",
                "isStateless": False,
                "description": "ssh",
                "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}},
            },
            {  # stale DNS rule: must be replaced
                "protocol": "17",
                "source": "192.0.2.0/24",
                "sourceType": "CIDR_BLOCK",
                "isStateless": False,
                "udpOptions": {"destinationPortRange": {"min": 53, "max": 53}},
            },
            {  # ICMP rule: must be preserved
                "protocol": "1",
                "source": "0.0.0.0/0",
                "sourceType": "CIDR_BLOCK",
                "isStateless": False,
                "icmpOptions": {"type": 3, "code": 4},
            },
            {  # all-protocols rule: preserved (not DNS-specific)
                "protocol": "all",
                "source": "10.0.0.0/8",
                "sourceType": "CIDR_BLOCK",
                "isStateless": False,
            },
        ]

    def test_non_dns_rules_preserved_dns_replaced(self):
        sources = ["203.0.113.0/24", "192.0.2.9/32"]
        result = updater.replace_dns_rules(self.existing(), sources, self.TCP, self.UDP)
        kept = [r for r in result if not updater.is_dns_rule(r, self.TCP, self.UDP)]
        self.assertEqual([r["protocol"] for r in kept], ["6", "1", "all"])
        self.assertEqual(kept[0]["description"], "ssh")
        dns = [r for r in result if updater.is_dns_rule(r, self.TCP, self.UDP)]
        self.assertEqual(len(dns), 6)  # 2 sources x (udp/53, tcp/53, tcp/853)
        self.assertEqual(sorted({r["source"] for r in dns}), sorted(sources))
        combos = {
            (
                r["protocol"],
                (r.get("tcpOptions") or r.get("udpOptions"))["destinationPortRange"]["min"],
            )
            for r in dns
        }
        self.assertEqual(combos, {("17", 53), ("6", 53), ("6", 853)})
        self.assertNotIn("192.0.2.0/24", {r["source"] for r in result})

    def test_single_source_three_rules(self):
        result = updater.replace_dns_rules([], ["203.0.113.0/24"], self.TCP, self.UDP)
        self.assertEqual(len(result), 3)
        self.assertTrue(all(r["sourceType"] == "CIDR_BLOCK" for r in result))
        self.assertTrue(all(r["isStateless"] is False for r in result))

    def test_is_dns_rule_edges(self):
        self.assertFalse(
            updater.is_dns_rule(
                {"protocol": "6", "tcpOptions": {"destinationPortRange": {"min": 853, "max": 900}}},
                self.TCP,
                self.UDP,
            )
        )
        self.assertFalse(updater.is_dns_rule({"protocol": "6"}, self.TCP, self.UDP))
        self.assertTrue(
            updater.is_dns_rule(
                {"protocol": "6", "tcpOptions": {"destinationPortRange": {"min": 853, "max": 853}}},
                self.TCP,
                self.UDP,
            )
        )


class SigningTests(unittest.TestCase):
    def test_get_canonical_string(self):
        signing, names, extra = updater.build_signing_string(
            "GET",
            "/20160918/securityLists/example-id",
            "iaas.us-ashburn-1.oraclecloud.com",
            "Thu, 01 Jan 2026 00:00:00 GMT",
        )
        self.assertEqual(
            signing,
            "(request-target): get /20160918/securityLists/example-id\n"
            "host: iaas.us-ashburn-1.oraclecloud.com\n"
            "date: Thu, 01 Jan 2026 00:00:00 GMT",
        )
        self.assertEqual(names, ["(request-target)", "host", "date"])
        self.assertEqual(extra, {})

    def test_put_canonical_string_includes_body_headers(self):
        body = b'{"ingressSecurityRules":[]}'
        signing, names, extra = updater.build_signing_string(
            "PUT",
            "/20160918/securityLists/example-id",
            "iaas.us-ashburn-1.oraclecloud.com",
            "Thu, 01 Jan 2026 00:00:00 GMT",
            body,
        )
        digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
        self.assertIn(f"x-content-sha256: {digest}", signing)
        self.assertIn("content-type: application/json", signing)
        self.assertIn(f"content-length: {len(body)}", signing)
        self.assertEqual(
            names,
            ["(request-target)", "host", "date", "x-content-sha256",
             "content-type", "content-length"],
        )
        self.assertEqual(extra["x-content-sha256"], digest)

    def test_authorization_header_with_mock_signer(self):
        cfg = updater.Config.__new__(updater.Config)
        cfg.oci_tenancy_ocid = "tenancy-example"
        cfg.oci_user_ocid = "user-example"
        cfg.oci_fingerprint = "aa:bb:cc"
        seen = {}

        def fake_signer(message: bytes) -> bytes:
            seen["message"] = message
            return b"\x01\x02\x03"

        headers = updater.sign_oci_request(
            cfg,
            "GET",
            "/20160918/securityLists/example-id",
            "iaas.example.oraclecloud.com",
            date="Thu, 01 Jan 2026 00:00:00 GMT",
            signer=fake_signer,
        )
        self.assertEqual(
            seen["message"].decode(),
            "(request-target): get /20160918/securityLists/example-id\n"
            "host: iaas.example.oraclecloud.com\n"
            "date: Thu, 01 Jan 2026 00:00:00 GMT",
        )
        auth = headers["authorization"]
        self.assertIn('keyId="tenancy-example/user-example/aa:bb:cc"', auth)
        self.assertIn('algorithm="rsa-sha256"', auth)
        self.assertIn('headers="(request-target) host date"', auth)
        self.assertIn(
            f'signature="{base64.b64encode(bytes([1, 2, 3])).decode()}"', auth
        )


class SecretFileTests(unittest.TestCase):
    def test_credentials_read_from_files_not_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, value in (
                ("oci_security_list_id", "list-example\n"),
                ("oci_tenancy_ocid", "tenancy-example\n"),
                ("oci_user_ocid", "user-example\n"),
                ("oci_fingerprint", "aa:bb:cc\n"),
            ):
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                    fh.write(value)
            env = {"SECRETS_DIR": tmp, "OCI_REGION": "us-ashburn-1"}
            with unittest.mock.patch.dict(os.environ, env, clear=True):
                cfg = updater.Config()
            self.assertEqual(cfg.oci_security_list_id, "list-example")
            self.assertEqual(cfg.oci_tenancy_ocid, "tenancy-example")
            self.assertTrue(cfg.enable_oci)
            cfg.validate()  # must not raise
            self.assertEqual(
                cfg.oci_private_key_path, os.path.join(tmp, "oci_api_key.pem")
            )
            self.assertEqual(cfg.ssh_key_path, os.path.join(tmp, "ssh_key"))

    def test_no_secret_files_disables_oci(self):
        with tempfile.TemporaryDirectory() as tmp:
            with unittest.mock.patch.dict(
                os.environ, {"SECRETS_DIR": tmp}, clear=True
            ):
                cfg = updater.Config()
            self.assertFalse(cfg.enable_oci)
            self.assertFalse(cfg.enable_ssh)


class RemoteCommandTests(unittest.TestCase):
    def cfg(self, remote=""):
        cfg = updater.Config.__new__(updater.Config)
        cfg.ssh_remote_command = remote
        return cfg

    def test_forced_command_args_only(self):
        cmd = updater.build_remote_command(
            self.cfg(), {"wan1_cidr": "203.0.113.0/24", "wan2_ip": "192.0.2.9"}, False
        )
        self.assertEqual(cmd, "--wan1-cidr 203.0.113.0/24 --wan2-ip 192.0.2.9")

    def test_wan2_none_and_dry_run(self):
        cmd = updater.build_remote_command(
            self.cfg("sudo /usr/local/sbin/apply.sh"),
            {"wan1_cidr": "203.0.113.0/24", "wan2_ip": None},
            True,
        )
        self.assertEqual(
            cmd,
            "sudo /usr/local/sbin/apply.sh --wan1-cidr 203.0.113.0/24 "
            "--wan2-ip none --dry-run",
        )

    def test_injection_attempt_rejected(self):
        with self.assertRaises(ValueError):
            updater.build_remote_command(
                self.cfg(),
                {"wan1_cidr": "203.0.113.0/24; rm -rf /", "wan2_ip": None},
                False,
            )


if __name__ == "__main__":
    unittest.main()
