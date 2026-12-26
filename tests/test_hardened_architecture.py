from __future__ import annotations

import json
import os
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests._helper_loader import REPO_ROOT, helper


ALLOWLIST_TOOL_PATH = REPO_ROOT / "tools" / "configure_allowlist.py"
ALLOWLIST_SPEC = importlib.util.spec_from_file_location(
    "grokbot_configure_allowlist", ALLOWLIST_TOOL_PATH
)
if ALLOWLIST_SPEC is None or ALLOWLIST_SPEC.loader is None:
    raise RuntimeError(f"could not load {ALLOWLIST_TOOL_PATH}")
configure_allowlist = importlib.util.module_from_spec(ALLOWLIST_SPEC)
ALLOWLIST_SPEC.loader.exec_module(configure_allowlist)


class ReadPolicyTests(unittest.TestCase):
    def test_empty_allowlist_environment_uses_bridge_default(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grokbot-policy-path-test-") as td:
            bridge = Path(td) / "bridge"
            probe = """
import importlib.util
import sys
from pathlib import Path

path = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("policy_path_probe", path)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
print(module.ALLOWLIST_PATH)
"""
            env = os.environ.copy()
            env["IMESSAGE_BRIDGE_DIR"] = str(bridge)
            env["COWORK_IMESSAGE_BRIDGE_DIR"] = str(bridge)
            env["COWORK_IMESSAGE_READ_ALLOWLIST"] = ""
            result = subprocess.run(
                [sys.executable, "-c", probe, str(REPO_ROOT / "bin" / "helper.py")],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            str(Path(os.path.abspath(bridge)) / "contacts" / "allowed_chats.txt"),
        )

    def test_product_policy_environment_uses_policy_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grokbot-policy-root-test-") as td:
            bridge = Path(td) / "bridge"
            policy = Path(td) / "policies" / "openai"
            probe = """
import importlib.util
import sys
from pathlib import Path

path = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("policy_root_probe", path)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
print(module.POLICY_ROOT)
print(module.READ_POLICY_PATH)
print(module.BLOCKLIST_PATH)
print(module.ALLOWLIST_PATH)
"""
            env = os.environ.copy()
            env["IMESSAGE_BRIDGE_DIR"] = str(bridge)
            env["IMESSAGE_POLICY_DIR"] = str(policy)
            env["COWORK_IMESSAGE_READ_ALLOWLIST"] = ""
            result = subprocess.run(
                [sys.executable, "-c", probe, str(REPO_ROOT / "bin" / "helper.py")],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                str(Path(os.path.abspath(policy))),
                str(Path(os.path.abspath(policy)) / "read_policy.txt"),
                str(Path(os.path.abspath(policy)) / "blocked_chats.txt"),
                str(Path(os.path.abspath(policy)) / "allowed_chats.txt"),
            ],
        )

    def test_policy_loader_rejects_directory_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grokbot-policy-dir-test-") as td:
            with mock.patch.object(helper, "log"):
                self.assertEqual(helper._load_list(Path(td)), ())

    def test_allowlist_defaults_to_deny_and_blocklist_takes_precedence(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="allowlist",
            allowlist=("+14155551234", "friend@example.com"),
            blocklist=("friend@example.com",),
        )
        messages = [
            {"chat_id": "+14155551234", "sender": "+14155551234"},
            {"chat_id": "friend@example.com", "sender": "friend@example.com"},
            {"chat_id": "+14155559876", "sender": "+14155559876"},
        ]

        filtered = helper.apply_read_policy(messages, policy)

        self.assertEqual(filtered, messages[:1])

    def test_allowlist_applies_to_contact_lookup(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="allowlist",
            allowlist=("alice@example.com",),
            blocklist=(),
        )
        result = helper.action_contacts_lookup(
            {"name": "Example"},
            None,
            {"alice@example.com": "Alice Example", "bob@example.com": "Bob Example"},
            policy,
        )
        self.assertEqual(result["matches"], [{"name": "Alice Example", "email": "alice@example.com"}])

    def test_email_entries_match_exactly(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("alice@example.com",), blocklist=()
        )
        self.assertTrue(helper.is_read_allowed("alice@example.com", "", policy))
        self.assertFalse(helper.is_read_allowed("alice@example.com.evil", "", policy))

    def test_phone_allowlist_enforces_handle_type_and_full_e164(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("+15552345678",), blocklist=()
        )
        self.assertTrue(helper.is_read_allowed("+15552345678", "", policy))
        self.assertTrue(helper.is_read_allowed("555-234-5678", "", policy))
        self.assertTrue(helper.is_read_allowed("tel:+15552345678(smsfp)", "", policy))
        self.assertFalse(helper.is_read_allowed("5552345678@evil.example", "", policy))
        self.assertFalse(helper.is_read_allowed("chat5552345678", "", policy))
        self.assertFalse(helper.is_read_allowed("+445552345678", "", policy))
        self.assertFalse(helper.is_read_allowed("00445552345678", "", policy))

        email_policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("5552345678@example.com",), blocklist=()
        )
        self.assertFalse(helper.is_read_allowed("+15552345678", "", email_policy))

    def test_bare_ambiguous_allowlist_entries_do_not_authorize(self) -> None:
        for bad_entry, handle in (
            ("11 91234 5678", "+11912345678"),
            ("415-155-1234", "415-155-1234"),
            ("12345678", "12345678"),
        ):
            policy = helper.PrivacyPolicy(mode="allowlist", allowlist=(bad_entry,), blocklist=())
            self.assertFalse(helper.is_read_allowed(handle, "", policy), bad_entry)

    def test_short_international_and_trunk_zero_phone_matching(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="allowlist",
            allowlist=("+298 123456", "+44 (0)20 7946 0958", "+39 (0)6 1234 5678"),
            blocklist=(),
        )
        self.assertTrue(helper.is_read_allowed("00298123456", "", policy))
        self.assertTrue(helper.is_read_allowed("+442079460958", "", policy))
        self.assertTrue(helper.is_read_allowed("+390612345678", "", policy))
        self.assertFalse(helper.is_read_allowed("+39612345678", "", policy))

        self.assertEqual(helper.validate_send_recipient("+298 123456"), "+298 123456")
        with self.assertRaises(ValueError):
            helper.validate_send_recipient("+29812")
        with self.assertRaises(ValueError):
            helper.validate_send_recipient("298123456")

    def test_blocklist_phone_matching_fails_closed_without_cross_type_match(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="blocklist",
            allowlist=(),
            blocklist=("+1 555 123 4567 (bob@work)", "+44 7700 900123"),
        )
        self.assertTrue(helper.is_blocked("+15551234567", "", policy))
        self.assertTrue(helper.is_blocked("*675551234567", "", policy))
        self.assertTrue(helper.is_blocked("07700 900123", "", policy))
        self.assertFalse(helper.is_blocked("5551234567@example.com", "", policy))
        self.assertFalse(helper.is_blocked("chat5551234567", "", policy))

    def test_contacts_visibility_and_chat_filter_enforce_handle_types(self) -> None:
        policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("+15551234567",), blocklist=()
        )
        contacts = {
            "+15551234567": "US Alice",
            "+445551234567": "UK Alice",
            "5551234567@evil.example": "Evil Alice",
        }
        visible = helper.filter_contacts(contacts, policy)
        self.assertEqual(visible, {"+15551234567": "US Alice"})

        lookup = helper.action_contacts_lookup({"name": "Alice"}, None, contacts, policy)
        self.assertEqual(
            lookup["matches"],
            [{"name": "US Alice", "phone": "+15551234567", "phone_last10": "5551234567"}],
        )

        self.assertTrue(helper.chat_filter_matches("+15551234567", "", "+15551234567"))
        self.assertFalse(helper.chat_filter_matches("5551234567@evil.example", "", "+15551234567"))
        self.assertFalse(helper.chat_filter_matches("+445551234567", "", "+15551234567"))
        self.assertTrue(helper.chat_filter_matches("262966", "", "262966"))
        self.assertFalse(helper.chat_filter_matches("262966@example.com", "", "262966"))

    def test_short_national_contacts_and_bare_chat_filter_and_index(self) -> None:
        sg_policy = helper.PrivacyPolicy(mode="allowlist", allowlist=("+6581234567",), blocklist=())
        self.assertEqual(
            helper.filter_contacts({"81234567": "SG Bob", "99999999": "Other"}, sg_policy),
            {"81234567": "SG Bob"},
        )
        bare_policy = helper.PrivacyPolicy(mode="allowlist", allowlist=("81234567",), blocklist=())
        self.assertEqual(helper.filter_contacts({"81234567": "SG Bob"}, bare_policy), {})
        fr_policy = helper.PrivacyPolicy(mode="allowlist", allowlist=("+33 6 12 34 56 78",), blocklist=())
        self.assertEqual(
            helper.filter_contacts({"0612345678": "FR Alice", "2125550123": "US Bob"}, fr_policy),
            {"0612345678": "FR Alice"},
        )

        self.assertFalse(helper.chat_filter_matches("2125550123", "", "1212"))
        self.assertTrue(helper.chat_filter_matches("+12125550123", "", "1212"))
        self.assertTrue(helper.chat_filter_matches("2125550123", "", "212"))

        self.assertFalse(helper.chat_filter_matches("6581234567", "", "081234567"))
        self.assertFalse(helper.chat_filter_matches("61234567", "", "061234567"))
        self.assertTrue(helper.chat_filter_matches("061234567", "", "061234567"))
        self.assertTrue(helper.chat_filter_matches("+39061234567", "", "061234567"))
        self.assertFalse(helper.chat_filter_matches("+3961234567", "", "061234567"))
        self.assertTrue(helper.chat_filter_matches("+447700900123", "", "07700 900123"))
        self.assertFalse(helper.chat_filter_matches("79123456789", "", "8 912 345 6789"))
        self.assertTrue(helper.chat_filter_matches("+79123456789", "", "8 912 345 6789"))

        contacts = helper._ContactsDict({"+447700900123": "UK Alice"})
        self.assertEqual(helper.lookup_name("07700 900123", "", contacts), "UK Alice")
        with mock.patch.object(helper, "_split_cc", side_effect=AssertionError("should reuse index")):
            self.assertEqual(helper.lookup_name("07700 900123", "", contacts), "UK Alice")
        contacts["+447700900123"] = "UK Alice Renamed"
        self.assertEqual(helper.lookup_name("07700 900123", "", contacts), "UK Alice Renamed")
        ambiguous = helper._ContactsDict({"+447700900123": "UK Alice", "+337700900123": "FR Bob"})
        self.assertEqual(helper.lookup_name("07700 900123", "", ambiguous), "")

        self.assertEqual(helper.lookup_name("2125551234", "", {"+442125551234": "UK Bob"}), "")
        self.assertNotIn("0612345678", helper._contact_keys("+39612345678"))
        self.assertEqual(helper.lookup_name("+39612345678", "", {"0612345678": "Rome"}), "")

        fr_block = helper.PrivacyPolicy(mode="blocklist", allowlist=(), blocklist=("06 12 34 56 78",))
        self.assertTrue(helper.is_blocked("612345678", "", fr_block))
        self.assertFalse(helper.is_blocked("612345678@evil.com", "", fr_block))
        sg_filter = helper.resolve_chat_filter("SG Bob", {"81234567": "SG Bob"})
        self.assertEqual(sg_filter, "national:81234567")
        self.assertTrue(helper.chat_filter_matches("81234567", "", sg_filter))
        self.assertTrue(helper.chat_filter_matches("+6581234567", "", sg_filter))
        self.assertFalse(helper.chat_filter_matches("+141581234567", "", sg_filter))
        nanp11 = helper._normalize_handle("12125550123")
        self.assertEqual(nanp11, "+12125550123")
        uk_allow = helper.PrivacyPolicy(mode="allowlist", allowlist=("+442125550123",), blocklist=())
        self.assertFalse(helper.is_contact_visible(nanp11, uk_allow))
        fo_block = helper.PrivacyPolicy(mode="blocklist", allowlist=(), blocklist=("+298123456",))
        self.assertTrue(helper.is_blocked("298123456", "", fo_block))
        self.assertFalse(helper.is_blocked("298123456@evil.com", "", fo_block))
        self.assertTrue(helper.chat_filter_matches("447700900123", "", "07700900123"))
        open_policy = helper.PrivacyPolicy(mode="blocklist", allowlist=(), blocklist=())
        with mock.patch.object(helper, "bridge_role", return_value="host"):
            res = helper.action_contacts_lookup({"name": "UK"}, None, {"07700900123": "UK Bare"}, open_policy)
        self.assertEqual(
            res["matches"],
            [{"name": "UK Bare", "phone_last10": "7700900123", "phone": "07700900123"}],
        )

    def test_configure_allowlist_validates_country_code_for_non_nanp(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "grokbot_configure_allowlist",
            REPO_ROOT / "tools" / "configure_allowlist.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.validate_entry("+298 123456"), "+298 123456")
        self.assertEqual(mod.validate_entry("415-555-1234"), "415-555-1234")
        with self.assertRaises(ValueError):
            mod.validate_entry("11 91234 5678")
        with self.assertRaises(ValueError):
            mod.validate_entry("415-155-1234")
        with self.assertRaises(ValueError):
            mod.validate_entry("++442071234567")

    def test_group_chat_ids_must_not_match_via_phone_last10(self) -> None:
        """Group chat IDs with 10+ digits must not collide with phone numbers."""
        # Group chat ID "chat1234567890" contains 10 digits, but should NOT match
        # phone number "+11234567890" via last-10 logic
        policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("+11234567890",), blocklist=()
        )
        # Phone number should match itself
        self.assertTrue(helper.is_read_allowed("+11234567890", "+11234567890", policy))
        # Group chat ID with same last 10 digits must NOT match the phone allowlist entry
        self.assertFalse(helper.is_read_allowed("chat1234567890", "", policy))
        self.assertFalse(helper.is_read_allowed("", "chat1234567890", policy))
        
        # Reverse: group chat ID in allowlist should not match phone with same digits
        policy_group = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("chat1234567890",), blocklist=()
        )
        # Group chat ID should match itself exactly
        self.assertTrue(helper.is_read_allowed("chat1234567890", "", policy_group))
        # Phone with same last 10 digits must NOT match the group chat allowlist entry
        self.assertFalse(helper.is_read_allowed("+11234567890", "+11234567890", policy_group))

    def test_group_chat_ids_match_exactly_case_insensitive(self) -> None:
        """Group chat IDs still match exactly, case-insensitively."""
        policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("chat123ABC",), blocklist=()
        )
        # Exact match with different case should work
        self.assertTrue(helper.is_read_allowed("chat123abc", "", policy))
        self.assertTrue(helper.is_read_allowed("CHAT123ABC", "", policy))
        # Different group chat ID should not match
        self.assertFalse(helper.is_read_allowed("chat123ABCD", "", policy))

    def test_non_phone_non_email_entries_match_exactly(self) -> None:
        """Non-email, non-group entries lacking 10 digits should match exactly."""
        # Odd allowlist tokens (e.g., short codes, special identifiers) should
        # still match via exact case-insensitive comparison
        policy = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("12345", "oddtoken"), blocklist=()
        )
        # "12345" has <10 digits, should match exactly (not via last-10)
        self.assertTrue(helper.is_read_allowed("12345", "", policy))
        self.assertFalse(helper.is_read_allowed("99912345", "", policy))
        # "oddtoken" has no digits, should match exactly
        self.assertTrue(helper.is_read_allowed("oddtoken", "", policy))
        self.assertFalse(helper.is_read_allowed("oddtoken2", "", policy))

    def test_blocklist_formatted_phone_in_group_chat_blocks_sender(self) -> None:
        """Blocklist phone entry must match formatted sender in group chats."""
        # Blocklist has canonical phone, group chat has formatted sender
        policy = helper.PrivacyPolicy(
            mode="blocklist", allowlist=(), blocklist=("+14155551234",)
        )
        # Group chat ID should not match the phone entry
        self.assertFalse(helper.is_blocked("chat123", "", policy))
        # Formatted sender phone should match the canonical blocklist entry
        self.assertTrue(helper.is_blocked("chat123", "+1-415-555-1234", policy))
        self.assertTrue(helper.is_blocked("chat123", "(415) 555-1234", policy))
        # Different phone should not match
        self.assertFalse(helper.is_blocked("chat123", "+14155559999", policy))

    def test_allowlisted_sender_does_not_open_unlisted_group_chat(self) -> None:
        policy = helper.PrivacyPolicy(mode="allowlist", allowlist=("+14155551234",), blocklist=())
        self.assertTrue(helper.is_read_allowed("+14155551234", "+14155551234", policy))
        self.assertFalse(helper.is_read_allowed("chat123", "", policy))
        self.assertFalse(helper.is_read_allowed("chat123", "+1-415-555-1234", policy))
        self.assertFalse(helper.is_read_allowed("chat123", "(415) 555-1234", policy))
        self.assertFalse(helper.is_read_allowed("+444155551234", "", policy))
        self.assertFalse(helper.is_read_allowed("4155551234@example.com", "", policy))
        group_policy = helper.PrivacyPolicy(mode="allowlist", allowlist=("chat123",), blocklist=())
        self.assertTrue(helper.is_read_allowed("chat123", "+14155559999", group_policy))

    def _group_msgs(self, sender: str) -> list[dict]:
        return [{"chat_id": "chat999", "sender": sender, "display_name": "",
                 "ts_ns": 1, "ts": "t", "is_from_me": False, "text": "family dinner tonight?"}]

    def _read_actions(self, msgs, participants, contacts, policy) -> dict:
        with mock.patch.object(helper, "fetch_messages", side_effect=lambda *a, **k: [dict(m) for m in msgs]), \
                mock.patch.object(helper, "load_chat_participants", return_value=participants):
            return {
                "review": helper.action_review({"days": 1}, None, contacts, policy),
                "search": helper.action_search({"term": "dinner"}, None, contacts, policy),
                "chat_history": helper.action_chat_history({"chat": "+15551234567"}, None, contacts, policy),
            }

    def test_group_messages_hidden_until_group_chat_is_allowlisted(self) -> None:
        msgs = self._group_msgs("+15551234567")
        participants = {"chat999": ["+15551234567", "+15552345678"]}
        contacts = {"+15551234567": "Bob Allowed", "+15552345678": "Carol Hidden"}
        sender_only = helper.PrivacyPolicy(mode="allowlist", allowlist=("+15551234567",), blocklist=())
        out = self._read_actions(msgs, participants, contacts, sender_only)
        self.assertEqual(out["review"]["counts"]["total_messages"], 0)
        self.assertEqual(out["search"]["match_count"], 0)
        self.assertEqual(out["chat_history"]["count"], 0)
        self.assertNotIn("family dinner", json.dumps(out))

        with_group = helper.PrivacyPolicy(
            mode="allowlist", allowlist=("+15551234567", "chat999"), blocklist=()
        )
        out = self._read_actions(msgs, participants, contacts, with_group)
        self.assertEqual(out["review"]["counts"]["total_messages"], 1)
        self.assertEqual(out["search"]["match_count"], 1)
        self.assertEqual(out["chat_history"]["count"], 1)
        self.assertNotIn("Carol", json.dumps(out))

    def test_review_group_labels_use_only_visible_contacts(self) -> None:
        policy = helper.PrivacyPolicy(mode="allowlist", allowlist=("chat999",), blocklist=())
        out = self._read_actions(self._group_msgs("+15552345678"), {"chat999": ["+15552345678"]},
                                 {"+15552345678": "Bob Secret"}, policy)
        self.assertNotIn("Bob", json.dumps(out))

    def test_blocked_contact_name_absent_from_review_and_search(self) -> None:
        policy = helper.PrivacyPolicy(mode="blocklist", allowlist=(), blocklist=("blocked@example.com",))
        msgs = self._group_msgs("+15551234567") + [dict(self._group_msgs("blocked@example.com")[0], ts_ns=2)]
        out = self._read_actions(msgs, {"chat999": ["+15551234567", "blocked@example.com"]},
                                 {"+15551234567": "Bob Visible", "blocked@example.com": "Mallory Blocked"}, policy)
        self.assertEqual(out["search"]["match_count"], 1)
        self.assertNotIn("blocked@example.com", json.dumps(out["search"]))
        self.assertNotIn("Mallory", json.dumps(out))

    @unittest.expectedFailure
    def test_blocked_handle_absent_from_group_label(self) -> None:
        # Canonical group_label still falls back to raw handles of every
        # participant, so a blocked email shows in blocklist mode. Needs a
        # canonical helper.py follow-up; do not diverge here.
        policy = helper.PrivacyPolicy(mode="blocklist", allowlist=(), blocklist=("blocked@example.com",))
        out = self._read_actions(self._group_msgs("+15551234567"),
                                 {"chat999": ["+15551234567", "blocked@example.com"]}, {}, policy)
        self.assertNotIn("blocked@example.com", json.dumps(out["review"]))

    def test_disallowed_contact_metadata_is_not_resolved(self) -> None:
        policy = helper.PrivacyPolicy(mode="allowlist", allowlist=(), blocklist=())
        contacts = {"alice@example.com": "Alice Example"}
        self.assertEqual(helper.filter_contacts(contacts, policy), {})

        with mock.patch.object(helper, "mint_send_nonce", return_value="nonce"):
            preview = helper.action_send_preview(
                {"to": "alice@example.com", "text": "hello"},
                None,
                contacts,
                policy,
            )
        self.assertEqual(preview["preview"]["resolved_name"], "")

    def test_root_policy_requirement_rejects_user_owned_allowlist(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grokbot-policy-test-") as td:
            allowlist = Path(td) / "allowed.txt"
            allowlist.write_text("+14155551234\n")
            with mock.patch.dict(
                os.environ,
                {
                    "COWORK_IMESSAGE_READ_POLICY": "allowlist",
                    "COWORK_IMESSAGE_REQUIRE_ROOT_POLICY": "1",
                },
            ), mock.patch.object(helper, "ALLOWLIST_PATH", allowlist), mock.patch.object(
                helper, "BLOCKLIST_PATH", Path(td) / "missing-blocklist"
            ), mock.patch.object(helper, "log"):
                policy = helper.load_privacy_policy()

        self.assertEqual(policy.mode, "allowlist")
        self.assertEqual(policy.allowlist, ())
        self.assertFalse(helper.is_read_allowed("+14155551234", "+14155551234", policy))


@unittest.skipUnless(shutil.which("clang"), "clang is required")
class WrapperValidationTests(unittest.TestCase):
    def test_product_path_derivations_use_checked_formatter(self) -> None:
        source = (REPO_ROOT / "bin" / "imessage_helper.c").read_text()

        self.assertIn("static int format_path", source)
        self.assertIn("bundle_owner != current_uid && bundle_owner != 0", source)
        for raw_target in (
            "snprintf(bridge_root",
            "snprintf(policy_dir",
            "snprintf(helper_py",
            "snprintf(send_gate_py",
            "snprintf(confirm_helper",
            "snprintf(python_interp",
            "snprintf(info_plist",
        ):
            self.assertNotIn(raw_target, source)

    @unittest.skipUnless(sys.platform == "darwin", "product bundle runtime is macOS-only")
    @unittest.skipUnless(shutil.which("codesign"), "codesign is required")
    def test_product_validate_only_escapes_json_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grokbot-json-path-test-") as td:
            root = Path(td)
            bundle = root / 'Test "Bridge\\App.app'
            macos = bundle / "Contents" / "MacOS"
            helpers = bundle / "Contents" / "Helpers"
            core_bin = bundle / "Contents" / "Resources" / "core" / "bin"
            framework = bundle / "Contents" / "Frameworks" / "Python.framework"
            python_bin = framework / "Versions" / "A"
            framework_resources = python_bin / "Resources"
            macos.mkdir(parents=True)
            helpers.mkdir(parents=True)
            core_bin.mkdir(parents=True)
            framework_resources.mkdir(parents=True)
            (bundle / "Contents" / "Info.plist").write_text(
                "<plist><dict>"
                "<key>CFBundleExecutable</key><string>TestApp</string>"
                "<key>CFBundleIdentifier</key><string>com.test.bridgepro</string>"
                "</dict></plist>"
            )
            (bundle / "Contents" / "Resources" / "AppIcon.icns").write_text("test icon\n")
            (core_bin / "helper.py").write_text("# helper\n")
            (core_bin / "send_gate.py").write_text("# send gate\n")
            confirmation = helpers / "imessage-confirm"
            python = python_bin / "Python"
            wrapper = helpers / "test-helper"
            app_source = root / "test_app.c"
            confirm_source = root / "confirm.c"
            python_source = root / "python.c"
            app_source.write_text("int main(void) { return 0; }\n")
            confirm_source.write_text("int main(void) { return 0; }\n")
            python_source.write_text("int main(void) { return 0; }\n")
            for output, source in (
                (macos / "TestApp", app_source),
                (confirmation, confirm_source),
                (python, python_source),
            ):
                compiled = subprocess.run(
                    ["clang", "-Wall", "-Wextra", "-Werror", "-O2", "-o", str(output), str(source)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(compiled.returncode, 0, compiled.stderr)
            (framework_resources / "Info.plist").write_text(
                "<plist><dict>"
                "<key>CFBundleExecutable</key><string>Python</string>"
                "<key>CFBundleIdentifier</key><string>org.python.python</string>"
                "<key>CFBundlePackageType</key><string>FMWK</string>"
                "</dict></plist>"
            )
            (framework / "Versions" / "Current").symlink_to("A")
            (framework / "Python").symlink_to("Versions/Current/Python")
            (framework / "Resources").symlink_to("Versions/Current/Resources")
            for target, identifier in (
                (framework, "org.python.python"),
                (confirmation, "com.test.bridgepro.confirm"),
            ):
                signed = subprocess.run(
                    ["codesign", "--force", "--sign", "-", "--identifier", identifier, str(target)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(signed.returncode, 0, signed.stderr)

            compile_result = subprocess.run(
                [
                    "clang",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-O2",
                    "-DIMESSAGE_PRODUCT_BUILD=1",
                    '-DAPP_SUPPORT_DIRNAME="TestBridgePro"',
                    '-DPYTHON_RELPATH="Versions/A/Python"',
                    '-DIMESSAGE_BUNDLE_ID="com.test.bridgepro"',
                    '-DIMESSAGE_CONFIRM_BUNDLE_ID="com.test.bridgepro.confirm"',
                    '-DIMESSAGE_PYTHON_BUNDLE_ID="org.python.python"',
                    '-DIMESSAGE_TEAM_ID="TESTTEAMID"',
                    '-DIMESSAGE_BUNDLE_REQUIREMENT="identifier \\"com.test.bridgepro\\""',
                    '-DIMESSAGE_CONFIRM_REQUIREMENT="identifier \\"com.test.bridgepro.confirm\\""',
                    '-DIMESSAGE_PYTHON_REQUIREMENT="identifier \\"org.python.python\\""',
                    '-DHELPER_DISPLAY_NAME="test-helper"',
                    "-o",
                    str(wrapper),
                    str(REPO_ROOT / "bin" / "imessage_helper.c"),
                    "-framework",
                    "Security",
                    "-framework",
                    "CoreFoundation",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            signed = subprocess.run(
                ["codesign", "--force", "--sign", "-", "--identifier", "com.test.bridgepro", str(bundle)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(signed.returncode, 0, signed.stderr)

            result = subprocess.run(
                [str(wrapper), "--product", "openai", "--validate-only"],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(
            payload["helper_py"],
            os.path.realpath(core_bin / "helper.py"),
        )
        self.assertIn('Test "Bridge\\App.app', payload["helper_py"])

    def test_wrapper_validates_every_loaded_component(self) -> None:
        with tempfile.TemporaryDirectory(prefix="grokbot-wrapper-test-") as td:
            root = Path(td)
            helper_script = root / "helper.py"
            send_gate = root / "send_gate.py"
            confirmation = root / "confirm"
            wrapper = root / "wrapper"
            helper_script.write_text(
                "import os\n"
                "print(os.environ['IMESSAGE_BRIDGE_DIR'])\n"
                "print(os.environ['COWORK_IMESSAGE_BRIDGE_DIR'])\n"
                "print(os.environ['COWORK_IMESSAGE_READ_ALLOWLIST'])\n"
            )
            send_gate.write_text("# trusted fixture\n")
            confirmation.write_text("#!/bin/sh\nexit 0\n")
            helper_script.chmod(0o500)
            send_gate.chmod(0o500)
            confirmation.chmod(0o700)

            compile_result = subprocess.run(
                [
                    "clang",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-O2",
                    f'-DHELPER_SCRIPT="{helper_script}"',
                    f'-DSEND_GATE_SCRIPT="{send_gate}"',
                    f'-DCONFIRM_HELPER="{confirmation}"',
                    f'-DBRIDGE_ROOT="{root / "bridge"}"',
                    f'-DPYTHON_INTERPRETER="{sys.executable}"',
                    "-o",
                    str(wrapper),
                    str(REPO_ROOT / "bin" / "imessage_helper.c"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)

            healthy = subprocess.run([str(wrapper)], capture_output=True, text=True, check=False)
            self.assertEqual(healthy.returncode, 0, healthy.stderr)
            self.assertEqual(
                healthy.stdout.splitlines(),
                [
                    str(root / "bridge"),  # IMESSAGE_BRIDGE_DIR
                    str(root / "bridge"),  # COWORK_IMESSAGE_BRIDGE_DIR
                    str(root / "bridge" / "contacts" / "allowed_chats.txt"),  # COWORK_IMESSAGE_READ_ALLOWLIST
                ],
            )

            send_gate.chmod(0o520)
            writable = subprocess.run([str(wrapper)], capture_output=True, text=True, check=False)
            self.assertEqual(writable.returncode, 5)
            self.assertIn("group/world writable", writable.stderr)

            send_gate.unlink()
            send_gate.symlink_to(helper_script)
            symlinked = subprocess.run([str(wrapper)], capture_output=True, text=True, check=False)
            self.assertEqual(symlinked.returncode, 3)
            self.assertIn("not a regular file", symlinked.stderr)


class HardenedInstallerTests(unittest.TestCase):
    def test_installer_bakes_root_owned_code_and_allowlist_requirements(self) -> None:
        script = (REPO_ROOT / "install-hardened.sh").read_text()
        self.assertIn('-DEXPECTED_CODE_UID=0', script)
        self.assertIn('-DREQUIRE_ROOT_POLICY=1', script)
        self.assertIn("-o root -g wheel", script)
        self.assertIn('READ_POLICY_MODE=\'"allowlist"\'', script)
        self.assertIn('USER_ROOT="$PRODUCT_ROOT/users/$UID"', script)

    def test_runtime_privacy_files_are_gitignored(self) -> None:
        entries = (REPO_ROOT / ".gitignore").read_text().splitlines()
        self.assertIn("contacts/allowed_chats.txt", entries)
        self.assertIn("contacts/read_policy.txt", entries)

    def test_installers_preflight_existing_runtime_paths(self) -> None:
        for name in ("install.sh", "install-hardened.sh"):
            script = (REPO_ROOT / name).read_text()
            self.assertIn("require_safe_runtime_entry", script, name)
            self.assertIn('[[ -L "$path" ]]', script, name)

    def test_allowlist_tool_has_fixed_per_user_destination_and_validation(self) -> None:
        path = configure_allowlist.allowlist_path()
        self.assertEqual(path.name, "allowed_chats.txt")
        self.assertEqual(path.parent.parent.name, str(os.getuid()))
        self.assertEqual(
            configure_allowlist.validate_entry("alice@example.com"),
            "alice@example.com",
        )
        for value in ("Alice Example", "bad@address", "chat id", "1234", "x\nroot"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                configure_allowlist.validate_entry(value)

    def test_plist_separates_code_and_runtime_roots(self) -> None:
        template = (REPO_ROOT / "com.jeffhuber.grokbot-imessage.plist.template").read_text()
        self.assertIn("{{CODE_ROOT}}/bin/grokbot-imessage-helper", template)
        self.assertIn("{{BRIDGE_ROOT}}/control/requests", template)
        self.assertNotIn("{{INSTALL_ROOT}}", template)

    def test_allowlist_install_creates_tempfile_in_private_directory(self) -> None:
        """Tempfile for allowlist install must be in a user-owned private directory."""
        with tempfile.TemporaryDirectory(prefix="grokbot-allowlist-temp-test-") as td:
            product_root = Path(td)
            product_root.chmod(0o700)
            user_dir = product_root / "users" / str(os.getuid())
            config_dir = user_dir / "config"
            config_dir.mkdir(parents=True, mode=0o700)
            allowlist = config_dir / "allowed_chats.txt"
            
            # Track where NamedTemporaryFile creates files
            temp_locations = []
            staging_dirs = []
            original_named_temp = tempfile.NamedTemporaryFile
            original_mkdtemp = tempfile.mkdtemp
            
            def track_tempfile(*args, **kwargs):
                handle = original_named_temp(*args, **kwargs)
                temp_locations.append(Path(handle.name).parent)
                return handle
            
            def track_mkdtemp(*args, **kwargs):
                dir_path = original_mkdtemp(*args, **kwargs)
                staging_dirs.append(Path(dir_path))
                return dir_path
            
            with mock.patch.object(configure_allowlist, "PRODUCT_ROOT", product_root):
                with mock.patch.object(tempfile, "NamedTemporaryFile", track_tempfile):
                    with mock.patch.object(tempfile, "mkdtemp", track_mkdtemp):
                        # Mock subprocess.run to avoid actually calling sudo
                        with mock.patch.object(subprocess, "run") as mock_run:
                            mock_run.return_value = mock.Mock(returncode=0)
                            try:
                                configure_allowlist.install_entries(allowlist, ["+14155551234"])
                            except Exception:
                                pass  # We're only testing where the temp file was created
            
            # Verify a staging directory was created
            self.assertEqual(len(staging_dirs), 1)
            staging_dir = staging_dirs[0]
            
            # Verify the temp file was created in the staging directory
            self.assertEqual(len(temp_locations), 1)
            temp_parent = temp_locations[0]
            self.assertEqual(temp_parent, staging_dir)
            
            # Verify staging directory is NOT the config directory
            self.assertNotEqual(os.path.realpath(staging_dir), os.path.realpath(config_dir))
    
    def test_allowlist_install_works_with_root_owned_parent(self) -> None:
        """Allowlist install must work when destination parent is root-owned."""
        with tempfile.TemporaryDirectory(prefix="grokbot-hardened-test-") as td:
            # Simulate hardened install layout: root-owned parent directory
            product_root = Path(td)
            user_dir = product_root / "users" / str(os.getuid())
            config_dir = user_dir / "config"
            config_dir.mkdir(parents=True, mode=0o755)
            allowlist = config_dir / "allowed_chats.txt"
            
            # Simulate root-owned parent (we can't actually make it root-owned in tests,
            # but we can verify the staging directory is separate)
            staging_dirs = []
            original_mkdtemp = tempfile.mkdtemp
            
            def track_mkdtemp(*args, **kwargs):
                dir_path = original_mkdtemp(*args, **kwargs)
                staging_dirs.append(Path(dir_path))
                return dir_path
            
            with mock.patch.object(configure_allowlist, "PRODUCT_ROOT", product_root):
                with mock.patch.object(tempfile, "mkdtemp", track_mkdtemp):
                    # Mock subprocess.run to avoid actually calling sudo
                    with mock.patch.object(subprocess, "run") as mock_run:
                        mock_run.return_value = mock.Mock(returncode=0)
                        try:
                            configure_allowlist.install_entries(allowlist, ["+14155551234"])
                        except Exception as e:
                            # Only propagate if it's not a cleanup-related error
                            if "staging directory" in str(e).lower():
                                raise
            
            # Verify a separate staging directory was created
            self.assertEqual(len(staging_dirs), 1)
            staging_dir = staging_dirs[0]
            
            # Verify staging directory is NOT the root-owned config directory
            self.assertNotEqual(staging_dir, config_dir)
            self.assertNotEqual(staging_dir.parent, config_dir)
            
            # Verify staging directory is in /tmp or similar temporary location
            self.assertTrue(
                str(staging_dir).startswith("/tmp/") or 
                str(staging_dir).startswith(str(tempfile.gettempdir())),
                f"Staging dir {staging_dir} should be in temp location"
            )
    
    def test_allowlist_install_rejects_symlinked_parent_path(self) -> None:
        """Allowlist parent validation must reject symlinked PRODUCT_ROOT."""
        with tempfile.TemporaryDirectory(prefix="grokbot-test-") as td:
            root = Path(td)
            # Create real directory structure
            real_product = root / "real_product"
            real_users = real_product / "users" / str(os.getuid())
            real_config = real_users / "config"
            real_config.mkdir(parents=True, mode=0o700)
            
            # Create decoy that symlinks to the real product root
            decoy_product = root / "decoy_product"
            decoy_product.symlink_to(real_product)
            
            # Construct allowlist path through the decoy
            decoy_allowlist = decoy_product / "users" / str(os.getuid()) / "config" / "allowed_chats.txt"
            
            # The allowlist doesn't exist yet, so the parent validation will run
            with mock.patch.object(configure_allowlist, "PRODUCT_ROOT", decoy_product):
                with self.assertRaises(RuntimeError) as ctx:
                    # Mock subprocess to avoid actual sudo call, but we should fail before that
                    with mock.patch.object(subprocess, "run") as mock_run:
                        mock_run.return_value = mock.Mock(returncode=0)
                        configure_allowlist.install_entries(decoy_allowlist, ["+14155551234"])
            
            # Verify it was rejected with specific PRODUCT_ROOT symlink error
            self.assertEqual(str(ctx.exception), "PRODUCT_ROOT must not be a symlink")
    
    def test_allowlist_install_rejects_symlink_in_subdirectory(self) -> None:
        """Parent validation must detect symlinks in subdirectory structure."""
        with tempfile.TemporaryDirectory(prefix="grokbot-test-") as td:
            root = Path(td)
            # Create real directory structure
            real_product = root / "real_product"
            real_users = real_product / "users" / str(os.getuid())
            real_config = real_users / "config"
            real_config.mkdir(parents=True, mode=0o700)
            
            # Create alt product with symlinked users directory
            alt_product = root / "alt_product"
            alt_product.mkdir()
            (alt_product / "users").symlink_to(real_users)
            
            # Construct allowlist path through the symlinked subdir
            alt_allowlist = alt_product / "users" / str(os.getuid()) / "config" / "allowed_chats.txt"
            
            # PRODUCT_ROOT is not itself a symlink, but contains symlink in subdirectory
            with mock.patch.object(configure_allowlist, "PRODUCT_ROOT", alt_product):
                with self.assertRaises(RuntimeError) as ctx:
                    with mock.patch.object(subprocess, "run") as mock_run:
                        mock_run.return_value = mock.Mock(returncode=0)
                        configure_allowlist.install_entries(alt_allowlist, ["+14155551234"])
            
            # Verify it was rejected with specific parent mismatch error (O_NOFOLLOW or comparison)
            error_msg = str(ctx.exception)
            self.assertTrue(
                "allowlist parent" in error_msg or "validation failed" in error_msg,
                f"Expected parent validation error, got: {ctx.exception}"
            )
    
    def test_allowlist_parent_check_fails_before_sudo_when_product_root_symlinked(self) -> None:
        """PRODUCT_ROOT symlink must fail-close on parent check, not post-install."""
        with tempfile.TemporaryDirectory(prefix="grokbot-test-") as td:
            root = Path(td)
            # Create real directory structure
            real_product = root / "real_product"
            real_users = real_product / "users" / str(os.getuid())
            real_config = real_users / "config"
            real_config.mkdir(parents=True, mode=0o700)
            
            # Create decoy PRODUCT_ROOT that symlinks to real location
            decoy_product = root / "decoy_product"
            decoy_product.symlink_to(real_product)
            
            # Construct allowlist path through decoy (doesn't exist yet)
            decoy_allowlist = decoy_product / "users" / str(os.getuid()) / "config" / "allowed_chats.txt"
            
            # Track whether sudo was called
            sudo_called = False
            def track_sudo(*args, **kwargs):
                nonlocal sudo_called
                sudo_called = True
                return mock.Mock(returncode=0)
            
            with mock.patch.object(configure_allowlist, "PRODUCT_ROOT", decoy_product):
                with self.assertRaises(RuntimeError) as ctx:
                    with mock.patch.object(subprocess, "run", side_effect=track_sudo):
                        configure_allowlist.install_entries(decoy_allowlist, ["+14155551234"])
            
            # Verify rejection happened BEFORE sudo (upfront PRODUCT_ROOT check)
            self.assertFalse(sudo_called, "sudo should not be called when PRODUCT_ROOT is symlink")
            self.assertEqual(str(ctx.exception), "PRODUCT_ROOT must not be a symlink")


if __name__ == "__main__":
    unittest.main()
