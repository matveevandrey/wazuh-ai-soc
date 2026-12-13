from pathlib import Path
import sqlite3
import sys
import unittest

RUNTIME = Path(__file__).resolve().parents[1] / "rootfs/opt/wazuh-ai"
sys.path.insert(0, str(RUNTIME))
import package_advisories as advisories
import vulnerability_feeds as feeds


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
        advisories.enqueue(self.db, [("cve", "CVE-2026-9000", ["CVE-2026-9000"], spec)],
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
