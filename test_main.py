
import unittest
import requests

from unittest.mock import patch
from main import (
    load_config,
    calculate_risk_score,
    risk_level,
    read_suricata,
    check_virustotal,
    action
)

config = load_config("config.json")


class TestMonitoring(unittest.TestCase):

    def test_risk_score(self):
        self.assertEqual(
            calculate_risk_score(4, 0, 1, config),
            14
        )

    def test_max_score(self):
        self.assertEqual(
            calculate_risk_score(20, 10, 5, config),
            100
        )

    def test_risk_levels(self):
        self.assertEqual(risk_level(0, config), "низкий")
        self.assertEqual(risk_level(25, config), "средний")
        self.assertEqual(risk_level(50, config), "высокий")
        self.assertEqual(risk_level(75, config), "критический")
        self.assertEqual(risk_level(None, config), "не определен")

    def test_suricata(self):
        self.assertEqual(
            read_suricata("eve.json"),
            {
                "8.8.8.8": 2,
                "1.1.1.1": 1,
                "9.9.9.9": 4
            }
        )

    def test_missing_file(self):
        self.assertEqual(
            read_suricata("nonexistent.json"),
            {}
        )

    @patch("main.requests.get")
    def test_api_timeout(self, mock_get):
        mock_get.side_effect = requests.exceptions.Timeout

        self.assertEqual(
            check_virustotal("8.8.8.8", "test_key", config),
            (None, "error")
        )

    @patch("main.requests.get")
    def test_api_limit(self, mock_get):
        mock_get.return_value.status_code = 429

        self.assertEqual(
            check_virustotal("8.8.8.8", "test_key", config),
            (None, "429")
        )


if __name__ == "__main__":
    unittest.main()
