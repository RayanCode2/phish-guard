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


class SecurityTests(unittest.TestCase):
    def test_reseau_local_refuse(self):
        for url in (
            "http://127.0.0.1:8000/",
            "http://192.168.0.1/",
            "http://169.254.169.254/",
            "http://[::1]/",
            "file:///etc/passwd",
        ):
            self.assertFalse(analyzer.is_public_url(url), url)

    def test_redirection_vers_reseau_local_non_suivie(self):
        first = unittest.mock.Mock(status_code=302, headers={"Location": "http://192.168.0.1/"})
        with patch.object(analyzer, "is_public_url", lambda u: "192.168" not in u), \
             patch.object(analyzer.requests.Session, "get", return_value=first) as get:
            analyzer.resolve_redirects("https://exemple.test/")
        self.assertEqual(get.call_count, 1)


class UrlhausTests(unittest.TestCase):
    def check(self, key, status=200, answer="ok"):
        reply = unittest.mock.Mock(status_code=status)
        reply.json.return_value = {"query_status": answer}
        with patch.object(analyzer, "URLHAUS_AUTH_KEY", key), \
             patch.object(analyzer.requests, "post", return_value=reply) as post:
            return analyzer.check_urlhaus("http://exemple.test/"), post

    def test_sans_cle_aucune_requete(self):
        found, post = self.check("")
        self.assertFalse(found)
        post.assert_not_called()

    def test_cle_envoyee_et_url_trouvee(self):
        found, post = self.check("ma-cle")
        self.assertTrue(found)
        self.assertEqual(post.call_args.kwargs["headers"], {"Auth-Key": "ma-cle"})

    def test_url_inconnue(self):
        self.assertFalse(self.check("ma-cle", answer="no_results")[0])

    def test_cle_refusee(self):
        with self.assertLogs("uvicorn.error", "WARNING"):
            self.assertFalse(self.check("mauvaise", status=401)[0])


if __name__ == "__main__":
    unittest.main()
