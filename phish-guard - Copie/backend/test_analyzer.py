import unittest
from unittest.mock import patch

import analyzer


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        analyzer._analysis_cache.clear()
        for name, fake in (
            ("check_urlhaus", lambda url: False),
            ("resolve_redirects", lambda url: (url, 0, False)),
        ):
            p = patch.object(analyzer, name, fake)
            p.start()
            self.addCleanup(p.stop)

    def level(self, url):
        return analyzer.analyze_url_full(url)["risk_level"]

    def test_sites_normaux_non_bloques(self):
        for url in (
            "https://boulangerie-tremblay.ca/nos-pains",
            "https://www.mon-epicerie-locale.ca/circulaire/semaine",
            "https://www.pineapple-farm-quebec.ca/",
        ):
            self.assertNotEqual(self.level(url), "danger", url)

    def test_pieges_signales(self):
        for url in (
            "https://sites.google.com/view/paypal-verify-login",
            "https://paypa1-secure.com/",
            "https://secure-desjardins-connexion.com/",
        ):
            self.assertNotEqual(self.level(url), "safe", url)


if __name__ == "__main__":
    unittest.main()
