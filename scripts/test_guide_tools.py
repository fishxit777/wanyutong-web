"""Offline release checks for the six localized reading paths."""
import base64
import hashlib
from pathlib import Path
import unittest
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
LOCALES = dict(zip(("", "zh-cn", "en", "ja", "ko", "id"), ("zh-Hant", "zh-Hans", "en", "ja", "ko", "id")))


def page(directory, name):
    return BeautifulSoup((directory / name).read_text("utf-8"), "html.parser")


class FieldGuides(unittest.TestCase):
    def test_six_languages(self):
        for prefix, locale in LOCALES.items():
            root = ROOT / prefix
            directory = page(root, "blog.html")
            cards = directory.select("a.knowledge-card")
            self.assertEqual(len(cards), 13)
            covers = set()
            articles = set()
            for card in cards:
                name = card["href"].split("/")[-1]
                with self.subTest(locale=locale, article=name):
                    self.assertEqual((ROOT / card["href"].lstrip("/")).resolve(), (root / name).resolve())
                    articles.add(name)
                    guide = page(root, name)
                    cover = card.select_one("img.wyt-cover")
                    image = guide.select_one("figure.wyt-plate img")
                    self.assertEqual(image["src"], cover["src"])
                    self.assertTrue(image["alt"].strip())
                    covers.add(image["src"])
                    asset = ROOT / image["src"].lstrip("/")
                    self.assertTrue(asset.is_file() and asset.with_suffix(".jpg").is_file())
                    self.assertTrue(guide.select_one('meta[property="og:image"]')["content"].endswith(asset.stem + ".jpg"))
                    self.assertEqual(len(guide.select(".wyt-aid input[type=checkbox]")), 3)
                    self.assertEqual(len(guide.select("#practice-check details")), 1)
                    samples = guide.select(".wyt-sample")
                    self.assertEqual(len(samples), 2 if name == "blog-language-settings.html" else 1)
                    for sample in samples:
                        self.assertTrue(sample.select_one("p.wyt-text").get_text(strip=True))
                        self.assertEqual(len(sample.select("button.wyt-copy[type=button]")), 1)
                    if name == "blog-language-settings.html":
                        self.assertEqual([x.get_text() for x in guide.select(".wyt-text")],
                                         ["@語言設定 日文 繁體中文", "@語言設定 日文 簡體中文"])
            self.assertEqual(len(covers), 13)
            self.assertEqual(len(articles), 13)
            paths = page(root, "industries.html").select("a.wf-guide-heading")
            self.assertEqual(len(set(link["href"] for link in paths)), 4)
            for link in paths:
                self.assertIn(link["href"].split("/")[-1], articles)
                self.assertEqual((ROOT / link["href"].lstrip("/")).parent, root)

    def test_media_and_assets(self):
        for prefix, locale in LOCALES.items():
            films = set()
            for doc in (ROOT / prefix).glob("*.html"):
                html = doc.read_text("utf-8")
                if "wyt-field.js" not in html:
                    continue
                parsed = BeautifulSoup(html, "html.parser")
                for node in parsed.select('script[src*="wyt-field."],link[href*="wyt-field."],script[src*="wyt-workflow."],link[href*="wyt-workflow."]'):
                    path = ROOT / (node.get("src") or node["href"]).lstrip("/")
                    checksum = base64.b64encode(hashlib.sha384(path.read_bytes()).digest()).decode()
                    self.assertEqual(node["integrity"], "sha384-" + checksum)
                if doc.stem in ("index", "start", "industries", "pricing"):
                    self.assertEqual(len(parsed.select("#wyt-steps")), 1)
                for panel in parsed.select("details.wyt-film"):
                    film = panel.select_one("video[controls][playsinline]")
                    self.assertNotIn("autoplay", film.attrs)
                    self.assertEqual(film["preload"], "none")
                    self.assertEqual({t["srclang"] for t in film.select("track")}, set(LOCALES.values()))
                    self.assertEqual([t["srclang"] for t in film.select("track[default]")], [locale] if prefix else [])
                    films.add(film["src"])
                    for asset in [film["src"], film["poster"], panel.select_one('a')["href"]] + [t["src"] for t in film.select("track")]:
                        self.assertTrue((ROOT / asset.lstrip("/")).is_file(), asset)
            self.assertEqual(len(films), 4)

if __name__ == "__main__":
    unittest.main()
