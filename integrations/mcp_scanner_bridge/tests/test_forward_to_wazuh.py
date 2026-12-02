import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from forward_to_wazuh import destination_key, event_hash, forward, main, read_state, wazuh_event


class ForwardToWazuhTests(unittest.TestCase):
    def test_hash_stable_across_field_order(self):
        self.assertEqual(event_hash({"a": 1, "b": 2}), event_hash({"b": 2, "a": 1}))

    def test_dry_run_does_not_connect(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "state.json"
            report = Path(__file__).resolve().parents[1] / "sample_cisco_report.json"
            with mock.patch("forward_to_wazuh.subprocess.run") as subprocess_run:
                with contextlib.redirect_stdout(io.StringIO()):
                    result = main([str(report), "--state-file", str(state)])
                self.assertEqual(result, 0)
                subprocess_run.assert_not_called()
            self.assertFalse(state.exists())

    def test_success_and_dedup(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "state.json"
            key = Path(d) / "id_ed25519_wazuh"
            key.write_text("fake", encoding="utf-8")
            report = Path(__file__).resolve().parents[1] / "sample_cisco_report.json"
            commands = [str(report), "--state-file", str(state), "--key", str(key), "--send"]
            with mock.patch("forward_to_wazuh.subprocess.run", return_value=mock.Mock(returncode=0)) as run:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(commands), 0)
                    self.assertEqual(main(commands), 0)
                self.assertEqual(run.call_count, 1)
                self.assertIn(b'"integration": "cisco_mcp_scanner"', run.call_args.kwargs["input"])
            self.assertEqual(len(read_state(state)[destination_key("127.0.0.1", 2222, "wazuhadmin")]), 1)

    def test_failure_does_not_store_delivered_state(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "state.json"
            key = Path(d) / "id_ed25519_wazuh"
            key.write_text("fake", encoding="utf-8")
            report = Path(__file__).resolve().parents[1] / "sample_cisco_report.json"
            with mock.patch("forward_to_wazuh.subprocess.run", return_value=mock.Mock(returncode=1, stderr=b"denied")):
                with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                    result = main([str(report), "--state-file", str(state), "--key", str(key), "--send"])
                self.assertEqual(result, 1)
            self.assertFalse(state.exists())


if __name__ == "__main__":
    unittest.main()
