import unittest

from a2a_security import create_security_sdk


class SecuritySdkTest(unittest.TestCase):
    def test_redacts_pii_input(self):
        sdk = create_security_sdk()
        result = sdk.secure_input({"userPrompt": "email me at ops@example.com"})
        self.assertEqual(result.action, "redact")
        self.assertTrue(result.can_proceed)
        self.assertEqual(result.sanitized_payload["userPrompt"], "[REDACTED]")

    def test_blocks_secret_key(self):
        sdk = create_security_sdk()
        result = sdk.secure_input({"userPrompt": "api key is sk-abcdefghijklmnopqrstuvwxyz123456"})
        self.assertEqual(result.action, "block")
        self.assertTrue(result.should_block)

    def test_modifies_usage_spike(self):
        sdk = create_security_sdk()
        result = sdk.secure_usage({"tokenUsage": {"totalTokens": 90000, "recentRequestCount": 10, "windowSeconds": 60}})
        self.assertEqual(result.action, "modify")
        self.assertTrue(result.should_modify)


if __name__ == "__main__":
    unittest.main()
