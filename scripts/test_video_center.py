"""Offline checks for the six tutorial catalogues. Run from a checkout with assets."""
import re
import unittest
from pathlib import Path
from urllib.parse import urlsplit
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
LOCALES = dict(zip(("", "zh-cn/", "en/", "ja/", "ko/", "id/"),
                   ("zh-Hant", "zh-Hans", "en", "ja", "ko", "id")))
CAMPAIGN = tuple(f"f0{i}" for i in range(1, 7))
KEYS = CAMPAIGN + ("film1", "film2", "film3", "film4", "guide", "setup", "plans", "secretary")


def page(name):
    return BeautifulSoup((ROOT / name).read_text(encoding="utf-8"), "html.parser")


class CatalogueTests(unittest.TestCase):
    def test_local_entry_and_navigation(self):
        destinations = {f"/{folder}videos.html" for folder in LOCALES}
        for folder, lang in LOCALES.items():
            with self.subTest(lang=lang):
                home = page(folder + "index.html")
                entry, = home.select("#hero a.video-entry")
                self.assertIn(entry["href"], {"videos.html#f02", f"/{folder}videos.html#f02"})
                self.assertTrue((ROOT / entry.img["src"].lstrip("/")).is_file())
                hub = page(folder + "videos.html")
                self.assertEqual(hub.html["lang"], lang)
                card, = hub.select('.library a[data-lesson="f02"]')
                self.assertEqual(card.img["src"], entry.img["src"])
                self.assertTrue(entry.strong.get_text(strip=True))
                catalogue, = home.select("#hero a.video-more")
                self.assertIn(catalogue["href"], {"videos.html", f"/{folder}videos.html"})
                self.assertIn(hub.h1.text, catalogue.text)
                self.assertIn("14", catalogue.text)
                join, = hub.select("#viewer a.viewer-join")
                self.assertTrue(join.has_attr("hidden"))
                self.assertEqual(join["href"].lstrip("/"), folder + "join.html")
                self.assertEqual(hub.select_one("link[rel=canonical]")["href"],
                                 "https://wanyutong.tw/" + folder + "videos.html")
                self.assertEqual({a["href"] for a in hub.select(".wyt-language-options a")}, destinations)
                self.assertEqual(hub.select_one(".wyt-language-options a[aria-current]")["lang"], lang)
                self.assertFalse(hub.select("video,iframe,.adsbygoogle,script[src*='ads']"))
                tracker, = hub.select("script[src*='analytics']")
                self.assertEqual(tracker['src'], ('/' if folder else '') + 'assets/wanyutong-analytics.js?v=20270102-factory')
                self.assertTrue(tracker.has_attr("defer"))
                footer = {el["href"].lstrip("/") for el in hub.select("footer a[href]")}
                self.assertLessEqual({folder + "pricing.html", folder + "join.html"}, footer)
                for el in hub.select("[src],link[rel=stylesheet]"):
                    path = urlsplit(el.get("src") or el["href"])
                    self.assertFalse(path.netloc)
                    self.assertTrue((ROOT / path.path.lstrip("/")).is_file())

    def test_unique_sources(self):
        expected = None
        for folder in LOCALES:
            hub = page(folder + "videos.html")
            links = hub.select(".library a")
            self.assertEqual([a["data-lesson"] for a in links], list(KEYS))
            self.assertEqual([a["data-type"] for a in links], ["factory"] * 6 + ["short"] * 4 + ["tutorial"] * 4)
            paths = [a["href"].lstrip("/") for a in links]
            self.assertEqual(len(set(paths)), 14)
            self.assertEqual(hub.select_one(".play-guide")["href"].lstrip("/"), paths[KEYS.index("guide")])
            self.assertEqual([a["id"] for a in links[:6]], list(CAMPAIGN))
            self.assertEqual([b.span.text for b in hub.select(".categories button")], ["14", "6", "4", "4"])
            for key, link in zip(CAMPAIGN, links):
                self.assertEqual(link["href"].lstrip("/"), f"assets/factory/{key}.mp4")
                self.assertEqual(link.img["src"].lstrip("/"), f"assets/factory/{key}.jpg")
            self.assertEqual(paths, expected or paths)
            expected = paths
            for link, path in zip(links, paths):
                self.assertTrue((ROOT / path).is_file() and path.endswith(".mp4"))
                self.assertTrue(link.h2.text and link.p.text and link.time.text)
                self.assertTrue((ROOT / link.img["src"].lstrip("/")).is_file())

    def test_cue_times(self):
        for link in page("videos.html").select(".library a"):
            source = ROOT / link["href"].lstrip("/")
            lesson = link["data-lesson"]
            reference = None
            for language in LOCALES.values():
                if lesson.startswith("film") or lesson in CAMPAIGN:
                    path = source.with_suffix(f".{language}.vtt")
                elif lesson == "guide":
                    path = ROOT / f"assets/guide-captions/{language}.vtt"
                elif language == "zh-Hant":
                    path = source.with_suffix(".vtt")
                else:
                    path = ROOT / f"assets/lesson-captions/{lesson}.{language}.vtt"
                contents = path.read_text(encoding="utf-8-sig")
                self.assertTrue(contents.startswith("WEBVTT"))
                stamps = re.findall(r"^(.+ --> .+)\n(?=\S)", contents, re.M)
                self.assertTrue(stamps, path.name)
                self.assertEqual(len(stamps), contents.count("-->"))
                self.assertEqual(stamps, reference or stamps, path.name)
                reference = stamps


if __name__ == "__main__":
    unittest.main()
