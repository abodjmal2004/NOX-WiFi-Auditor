import os
import tempfile
import unittest

from nox.scanner.airodump import AirodumpScanner

SAMPLE_CSV = """\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
AA:BB:CC:DD:EE:01, 2026-12-06 10:00:00, 2026-12-06 10:01:00,  6,  54, WPA2, CCMP, PSK, -42, 100, 12, 0.  0.  0.  0,   8, TestNet,
AA:BB:CC:DD:EE:02, 2026-12-06 10:00:00, 2026-12-06 10:01:00, 11,  54, WPA2, CCMP, PSK, -65,  50,  0, 0.  0.  0.  0,   0, <length: 0>,
AA:BB:CC:DD:EE:03, 2026-12-06 10:00:00, 2026-12-06 10:01:00,  1,  54, OPN, , , -70

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
11:22:33:44:55:01, 2026-12-06 10:00:10, 2026-12-06 10:01:00, -50, 25, AA:BB:CC:DD:EE:01, TestNet
11:22:33:44:55:02, 2026-12-06 10:00:20, 2026-12-06 10:01:00, -55, 10, AA:BB:CC:DD:EE:01, TestNet
"""


class TestAirodumpParser(unittest.TestCase):
    def test_parse_csv_extracts_targets_and_clients(self):
        scanner = AirodumpScanner("wlan0mon")
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as tmp:
            tmp.write(SAMPLE_CSV)
            csv_path = tmp.name

        try:
            scanner.parse_csv(csv_path)
        finally:
            os.remove(csv_path)

        # Row with < 14 columns is skipped; 2 valid AP rows remain.
        self.assertEqual(len(scanner.targets), 2)

        first, second = scanner.targets
        self.assertEqual(first.bssid, "AA:BB:CC:DD:EE:01")
        self.assertEqual(first.channel, "6")
        self.assertEqual(first.power, "-42")
        self.assertEqual(first.encryption, "WPA2")
        self.assertEqual(first.essid, "TestNet")
        self.assertEqual(first.clients, 2)

        self.assertEqual(second.bssid, "AA:BB:CC:DD:EE:02")
        self.assertEqual(second.channel, "11")
        self.assertEqual(second.power, "-65")
        self.assertEqual(second.encryption, "WPA2")
        self.assertEqual(second.essid, "<length: 0>")
        self.assertEqual(second.clients, 0)

    def test_parse_csv_missing_file_is_noop(self):
        scanner = AirodumpScanner("wlan0mon")
        scanner.parse_csv("/nonexistent/path/nox_missing.csv")
        self.assertEqual(scanner.targets, [])


if __name__ == "__main__":
    unittest.main()
