import argparse
import json
import unittest
from datetime import datetime
from unittest.mock import MagicMock, mock_open, patch

from dateutil import parser

from tcs_garr.commands.list_certificates import ListCertificatesCommand
from tcs_garr.harica_client import HaricaClient
from tcs_garr.utils import CertificateStatus

# "Now" returned by `execute` after the pytz to zoneinfo migration.
DEMO_FIXED_NOW = datetime(2026, 12, 13, 12, 0, 0)
DEMO_CERT_DN = "CN=cert.example.org"

def iso(value):
    return value.isoformat()


class TestFullInfo(unittest.TestCase):
    def setUp(self):
        with patch.object(HaricaClient, "prepare_client"):
            self.client = HaricaClient("user@example.org", "password")
        self.client.full_name = "User"
        # GetSSLCertificate of a revoked certificate
        self.info = {"transactionId": None, "isRevoked": False, "serial": "01"}

    def _post(self, entries):
        responses = [MagicMock(json=MagicMock(return_value=entries))]
        responses += [MagicMock(json=MagicMock(return_value=dict(self.info))) for _ in entries]
        self.client._HaricaClient__make_post_request = MagicMock(side_effect=responses)

    def test_list_certificates_keeps_list_fields(self):
        self._post([{"transactionId": "tx-1", "isRevoked": True}])
        cert = self.client.list_certificates(status=CertificateStatus.REVOKED, full_info=True)[0]
        self.assertEqual((cert["transactionId"], cert["isRevoked"], cert["serial"]), ("tx-1", True, "01"))

    def test_list_user_certificates_keeps_list_fields(self):
        self._post([{"transactionId": "tx-1", "transactionStatus": "Completed", "isRevoked": True}])
        cert = self.client.list_user_certificates(full_info=True)[0]
        self.assertEqual((cert["transactionId"], cert["status"], cert["serial"]), ("tx-1", "Revoked", "01"))


class TestAdminStatuses(unittest.TestCase):
    PAGES = {
        CertificateStatus.VALID: [{"transactionId": "tx-1"}],
        CertificateStatus.REVOKED: [{"transactionId": "tx-2"}],
        CertificateStatus.COMPLETED: [{"transactionId": "tx-1"}, {"transactionId": "tx-2"}],
    }

    def _list(self, statuses):
        def list_certificates(start_index, status, full_info):
            page = self.PAGES.get(status, []) if start_index == 0 else []
            return [dict(cert, status=status.value) for cert in page]

        args = argparse.Namespace(acme_account_id=None, fqdn=None, type=None)
        command = ListCertificatesCommand(args, None)
        command._harica_client = MagicMock(
            list_certificates=MagicMock(side_effect=list_certificates),
            list_acme_certificates=MagicMock(return_value=[]),
        )
        certificates, _ = command.list_certificates_as_admin(None, statuses)
        return {cert["transactionId"]: cert["status"] for cert in certificates}

    def test_completed_does_not_duplicate_certificates(self):
        statuses = [s for s in CertificateStatus if s != CertificateStatus.ALL]
        self.assertEqual(self._list(statuses), {"tx-1": "Valid", "tx-2": "Revoked"})

    def test_certificate_status_wins_over_completed_in_any_order(self):
        statuses = [CertificateStatus.COMPLETED, CertificateStatus.VALID]
        self.assertEqual(self._list(statuses), {"tx-1": "Valid", "tx-2": "Completed"})

    def test_completed_alone_lists_every_request(self):
        self.assertEqual(self._list([CertificateStatus.COMPLETED]), {"tx-1": "Completed", "tx-2": "Completed"})


class ListCertificatesExecuteTests(unittest.TestCase):
    """
    These tests are written before the pytz to zoneinfo migration,
    should work idempotently before and after the migration.
    """

    def _run(self, certificates, expired_since=None, expiring_in=None, export=None):
        args = argparse.Namespace(
            expired_since=expired_since,
            expiring_in=expiring_in,
            user=None,
            status=[CertificateStatus.VALID],
            export=export,
            json=None,
            full=False,
            fqdn=None,
            type=None,
            acme_account_id=None,
        )
        with patch.object(HaricaClient, "prepare_client"):
            client = HaricaClient("user@example.org", "password")
        # Regular user: `execute` calls `list_certificates_as_user`.
        client.token = "test-token"
        client.has_role = MagicMock(return_value=True)
        client.uses_user_endpoints = MagicMock(return_value=True)
        client.list_user_certificates = MagicMock(side_effect=lambda full_info: [dict(c) for c in certificates])

        harica_config = MagicMock()
        harica_config.username = "user@example.org"
        harica_config.output_folder = "/nonexistent"  # only the export test writes a file
        command = ListCertificatesCommand(args, harica_config)
        command._harica_client = client
        # Capture the rendered table without going through the shared logger.
        command.logger = MagicMock()
        return command

    def _execute(self, command):
        with (
            patch("tcs_garr.commands.list_certificates.datetime") as dt,
            patch("tcs_garr.commands.list_certificates.parser.isoparse", wraps=parser.isoparse) as isoparse,
        ):
            dt.min = datetime.min
            # Return an aware "now" when the code calls datetime.now(tz=...) (production behavior);
            # naive otherwise, like the stdlib.
            dt.now.side_effect = lambda tz=None: DEMO_FIXED_NOW.replace(tzinfo=tz) if tz else DEMO_FIXED_NOW
            command.execute()
        return isoparse

    def _rendered_rows(self, command):
        calls = [c.args[0] for c in command.logger.info.call_args_list]
        table = next(text for text in calls if text.lstrip().startswith("+"))
        return [line for line in table.splitlines() if line.startswith("|") and "Expire at" not in line]

    def _rendered_ids(self, command):
        return [row.split("|")[1].strip() for row in self._rendered_rows(command)]

    def _log_messages(self, command):
        return [c.args[0] for c in command.logger.info.call_args_list]

    def test_naive_date_is_parsed_as_utc(self):
        # A naive certificateValidTo is parsed by isoparse and treated as UTC for filtering.
        certs = [
            {"transactionId": "tx-1", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2027-01-01T00:00:00"},
            {"transactionId": "tx-2", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-20T00:00:00"},
        ]
        command = self._run(certs, expiring_in=10)
        isoparse = self._execute(command)

        self.assertCountEqual(
            [call.args[0] for call in isoparse.call_args_list], ["2027-01-01T00:00:00", "2026-12-20T00:00:00"]
        )
        # Only tx-2 (2026-12-20, naive => UTC) is before FIXED_NOW + 10 days (2026-12-23).
        self.assertEqual(self._rendered_ids(command), ["tx-2"])
        self.assertEqual(command.harica_client.list_user_certificates.call_count, 1)

    def test_expired_since_includes_boundary(self):
        # --expired-since uses <=, so a certificate exactly on the boundary is included.
        certs = [
            {"transactionId": "tx-1", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-03T12:00:00"},
            {"transactionId": "tx-2", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-04T00:00:00"},
        ]
        command = self._run(certs, expired_since=10)
        self._execute(command)

        # from_date == 2026-12-03T12:00:00: included (<=), the next day is not.
        self.assertEqual(self._rendered_ids(command), ["tx-1"])

    def test_expiring_in_excludes_boundary(self):
        # --expiring-in uses <, so a certificate exactly on the boundary is excluded.
        certs = [
            {"transactionId": "tx-1", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-23T12:00:00"},
            {"transactionId": "tx-2", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-23T11:59:59"},
        ]
        command = self._run(certs, expiring_in=10)
        self._execute(command)

        # to_date == 2026-12-23T12:00:00: excluded (<), the second before is included.
        self.assertEqual(self._rendered_ids(command), ["tx-2"])

    def test_aware_expiration_is_kept_as_is(self):
        # An offset-aware certificateValidTo is not re-localized; it is compared as-is.
        certs = [
            {"transactionId": "tx-1", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-20T02:00:00+02:00"},
            {"transactionId": "tx-2", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2027-01-01T00:00:00+00:00"},
        ]
        command = self._run(certs, expiring_in=10)
        self._execute(command)

        # 2026-12-20T02:00:00+02:00 == 2026-12-20T00:00:00Z, before the 10-day boundary.
        self.assertEqual(self._rendered_ids(command), ["tx-1"])

    def test_empty_expiration_is_treated_as_datetime_min(self):
        # A missing/empty expiry becomes aware datetime.min and still passes the filter.
        certs = [
            {"transactionId": "tx-1", "dN": DEMO_CERT_DN, "status": "Valid"},
            {"transactionId": "tx-2", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": ""},
            {"transactionId": "tx-3", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2027-01-01T00:00:00"},
        ]
        command = self._run(certs, expired_since=0)
        self._execute(command)

        # Both empty expirations are stored as datetime.min and pass the `<= now` filter.
        rows = self._rendered_rows(command)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(iso(datetime.min.replace(microsecond=0)) in row for row in rows))
        self.assertIn("Total certificates: 3", self._log_messages(command)[-2])

    def test_table_sorted_by_expiration_descending_with_utc_offsets(self):
        # The table is sorted by the raw ISO string, not by datetime value.
        certs = [
            {"transactionId": "naive", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-06-01T00:00:00"},
            {"transactionId": "aware", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-06-01T00:00:00+05:00"},
            {"transactionId": "empty", "dN": DEMO_CERT_DN, "status": "Valid"},
        ]
        command = self._run(certs)
        self._execute(command)

        # Sorting is by the raw string: "+" (0x2b) < "T" (0x54), and the empty value
        # became "0001-01-01T00:00:00" so it sorts last.
        self.assertEqual(self._rendered_ids(command), ["aware", "naive", "empty"])
        self.assertIn("Total certificates: 3", self._log_messages(command)[-2])

    def test_json_export_writes_filtered_certificates_in_sorted_order(self):
        # --export filters by date range, sorts descending, and writes certificates.json.
        certs = [
            {"transactionId": "tx-1", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2026-12-20T00:00:00"},
            {"transactionId": "tx-2", "dN": DEMO_CERT_DN, "status": "Valid", "certificateValidTo": "2027-01-01T00:00:00"},
            {"transactionId": "tx-3", "dN": DEMO_CERT_DN, "status": "Valid"},
        ]
        command = self._run(certs, expiring_in=10, export=True)
        # --export without a filename writes certificates.json and prints the same JSON;
        # read it back from the printed output.
        with patch("tcs_garr.commands.list_certificates.open", mock_open(), create=True) as mopen:
            with patch("builtins.print") as printed:
                self._execute(command)
        exported = json.loads(printed.call_args.args[0])
        self.assertEqual(mopen.call_args.args, ("/nonexistent/certificates.json", "w"))
        # Sorted by raw string descending: 2027 > 2026 > 0001-01-01. expiring_in=10 keeps
        # tx-1 and the empty tx-3 (datetime.min), drops tx-2, which expires in 2027.
        self.assertEqual([cert["transactionId"] for cert in exported], ["tx-1", "tx-3"])
        self.assertEqual(exported[0]["certificateValidTo"], "2026-12-20T00:00:00")
        self.assertEqual(exported[1]["certificateValidTo"], iso(datetime.min.replace(microsecond=0)))

if __name__ == "__main__":
    unittest.main()
