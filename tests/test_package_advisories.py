from pathlib import Path
import sqlite3
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

RUNTIME = Path(__file__).resolve().parents[1] / "rootfs/opt/wazuh-ai"
sys.path.insert(0, str(RUNTIME))
import package_advisories as advisories
import vulnerability_feeds as feeds
from rich_reporting import TelegramRejected


def cve_payload():
    return {"containers": {"cna": {"affected": [{
        "product": "ExampleAgent", "vendor": "Example", "defaultStatus": "unaffected",
        "versions": [{"version": "1.0.0", "lessThan": "1.2.0", "versionType": "semver", "status": "affected"}],
    }]}}}


def bdu_payload(cve):
    return {"cve_ids": [cve], "bdu": {"vulnerable_software": [{"soft": [{
        "name": [{"text": "ExampleAgent"}], "vendor": [{"text": "Example"}],
        "version": [{"text": "1.1.0"}],
    }]}]}}


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(feeds.SCHEMA + advisories.SCHEMA)
        self.now = 1800000000
        self.sources = [{"id": "cve", "type": "cve_list_v5"}, {"id": "bdu", "type": "bdu"}]
        for source in self.sources:
            feeds.save_state(self.db, source["id"], {"last_import_at": "2026-12-13T08:00:00Z"})
        self.db.commit()
        self.inventory = {"exampleagent": {
            ("001", "server", "exampleagent", "1.1.0", "example", "msi"),
            ("002", "patched", "exampleagent", "1.2.0", "example", "msi"),
            ("003", "different", "exampleagent", "1.1.0", "different", "msi"),
        }}

    def write(self, source, key, payload, published=None):
        feeds.save_record(self.db, source, key, None, published or self.now, self.now, payload)
        self.db.commit()

    def test_disabled_advisories_skip_inventory_and_delivery(self):
        client = Mock()
        database = Mock()
        for config in ({}, {"telegram_package_advisories": False}):
            soc = SimpleNamespace(CFG={"telegram_enabled": True, **config}, index_client=client)
            with patch.dict(sys.modules, {"soc": soc}):
                advisories.notify_after_import(database, None, None)
        client.assert_not_called()
        self.assertEqual(database.mock_calls, [])

    def test_bootstrap_delta_cross_source_dedup_and_delivery(self):
        self.write("cve", "CVE-2026-9000", cve_payload())
        self.assertEqual(advisories.select_records(self.db, self.sources, self.now), [])
        self.write("cve", "CVE-2026-9001", cve_payload())
        self.write("bdu", "BDU:2026-9001", bdu_payload("CVE-2026-9001"))
        self.write("cve", "CVE-2026-9002", cve_payload(), self.now - 86400)
        pending = advisories.select_records(self.db, self.sources, self.now)
        self.assertEqual(len(pending), 2)
        self.assertEqual(advisories.enqueue(self.db, pending, self.inventory, self.now), 1)
        self.assertEqual(advisories.select_records(self.db, self.sources, self.now), [])
        sent = []

        def send(body):
            sent.append(body)
            return 42

        advisories.deliver_pending(self.db, send, ValueError)
        advisories.deliver_pending(self.db, send, ValueError)
        self.assertEqual(len(sent), 1)
        self.assertIn("server (001)", sent[0])
        self.assertNotIn("patched", sent[0])
        self.assertNotIn("different", sent[0])
        self.assertNotIn("CVE-2026-9000", sent[0])

    def test_review_and_uncertain_deliveries_are_not_resent(self):
        spec = list(advisories.specs("cve_list_v5", cve_payload()))
        installed = {"exampleagent": {("001", "linux", "exampleagent", "1.1.0-1deb", "example", "deb")}}
        self.assertEqual(next(iter(advisories.applicable(spec, installed)))[-1], "review")
        advisories.enqueue(self.db, [("cve", "CVE-2026-9000", ["CVE-2026-9000"], spec, advisories.NO_CVSS)],
                           installed, self.now)
        sent = []

        def uncertain(body):
            sent.append(body)
            raise RuntimeError()

        with self.assertRaises(RuntimeError):
            advisories.deliver_pending(self.db, uncertain, ValueError)
        advisories.deliver_pending(self.db, uncertain, ValueError)
        self.assertEqual(len(sent), 1)
        self.assertEqual(self.db.execute("SELECT status FROM package_advisory_outbox").fetchone()[0], "uncertain")

    def test_cvss_and_full_host_list_in_rich_details(self):
        payload = cve_payload()
        cna = payload["containers"]["cna"]
        cna["providerMetadata"] = {"shortName": "VulDB"}
        cna["metrics"] = [{"cvssV3_1": {"baseScore": 3.3}}, {"cvssV4_0": {"baseScore": 4.8}}]
        score = advisories.cvss_label("cve_list_v5", payload)
        self.assertEqual(score, "CVSS 4.0 · 4,8/10 · VulDB")
        bdu = {"bdu": {"cvss3": [{"vector": [{"attributes": {"score": "7.4"}}]}]}}
        self.assertEqual(advisories.cvss_label("bdu", bdu), "CVSS 3 · 7,4/10 · БДУ ФСТЭК")
        rows = [(str(i), f"host-{i}", "squashfs-tools", "1:4.6.1-1", "review") for i in range(6)]
        key = "CVE-2026-9000"
        body, = advisories.format_advisory(key, [key], rows, score)
        calls = []

        def request(method, data):
            calls.append((method, data))
            return {"message_id": 42}

        self.assertEqual(advisories.send_advisory(request, 1, body, True), 42)
        method, data = calls[0]
        self.assertEqual(method, "sendRichMessage")
        header, _, details = data["rich_message"]["markdown"].partition("<summary>Подробнее</summary>")
        self.assertIn("Узлов с совпадениями: 6", header)
        self.assertIn("4,8/10", header)
        for i in range(6):
            self.assertNotIn(f"host-{i}", header)
            self.assertIn(f"host-{i}", details)

    def test_large_list_keeps_all_rows_in_html_fallback(self):
        rows = [(str(i), f"host-{i:03d}<&>", "example", "1.1.0", "affected") for i in range(180)]
        key = "CVE-2026-9000"
        pages = list(advisories.format_advisory(key, [key], rows))
        self.assertGreater(len(pages), 1)
        sent = []

        def request(method, data):
            if method == "sendRichMessage":
                raise TelegramRejected(400)
            self.assertEqual(data["parse_mode"], "HTML")
            sent.append(data["text"])
            return {"message_id": 42}

        for page in pages:
            self.assertLess(advisories.utf16_length(page), 4096)
            advisories.send_advisory(request, 1, page, True)
        self.assertEqual(len(sent), len(pages))
        for i in range(180):
            self.assertEqual("".join(sent).count(f"host-{i:03d}&lt;&amp;&gt;"), 1)
        self.assertTrue(all("<blockquote expandable>" in message for message in sent))
