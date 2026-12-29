"""Offline contract for the existing guide URLs and the shared error document."""
import re
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = "https://wanyutong.tw"
LOCALES = {"": "非實測", "zh-cn/": "未经实测", "en/": "not a live test",
           "ja/": "実測結果ではありません", "ko/": "실제 테스트 결과가 아닙니다",
           "id/": "bukan hasil uji langsung"}


class Tags(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def values(self, tag, attr, **filters):
        return [a[attr] for t, a in self.tags if t == tag and attr in a
                and all(a.get(k) == v for k, v in filters.items())]


def read(filename):
    return (ROOT / filename).read_text(encoding="utf-8")


class EditorialRegression(unittest.TestCase):
    def test_missing_page_recovery(self):
        s = read("404.html")
        tags = Tags(s)
        self.assertEqual(tags.values("meta", "content", name="robots"), ["noindex,follow"])
        self.assertFalse(any(t in ("script", "form", "iframe", "ins") for t, a in tags.tags))
        self.assertNotIn("adsbygoogle", s)
        self.assertCountEqual(tags.values("a", "href"),
                              ["/"+lang+name for lang in LOCALES
                               for name in ("", "blog.html", "faq.html", "contact.html")])

    def test_localized_exercises(self):
        names = {p.name for p in ROOT.glob("blog-*.html")} - {"blog-image-ocr-checklist.html"}
        self.assertEqual(len(names), 13)
        for lang, notice in LOCALES.items():
            questions = set()
            for name in sorted(names):
                page = lang + name
                s = read(page)
                self.assertEqual(s.count('id="practice-check"'), 1, page)
                block = s.split('id="practice-check"', 1)[1].split('</section>', 1)[0]
                self.assertIn(notice, block, page)
                self.assertRegex(block, r"<details>\s*<summary>[^<]+</summary>\s*<p>[^<]+</p>\s*</details>", page)
                self.assertIn('class="practice-log"', block, page)
                self.assertTrue(Tags(block).values("a", "href"), page)
                questions.add(re.search(r"<h2>([^<]+)</h2>", block)[1])
            self.assertEqual(len(questions), 13, lang)

    def test_no_duplicate_metadata_or_faq_links(self):
        for lang in LOCALES:
            p = lang + "blog-foreign-worker-safety-law.html"
            tags = Tags(read(p))
            self.assertEqual(tags.values("link", "href", rel="canonical"), [HOST + "/" + p])
            self.assertEqual(len(set(tags.values("link", "hreflang", rel="alternate"))), 7)
            self.assertEqual(len(tags.values("link", "href", rel="alternate")), 7)
            self.assertEqual(tags.values("script", "type").count("application/ld+json"), 1)
            ids = [a["id"] for t, a in Tags(read(lang+"faq.html")).tags if "id" in a]
            self.assertEqual(len(ids), len(set(ids)), lang)

    def test_sitemap_exactly_matches_indexable_canonicals(self):
        locs = [n.text for n in ET.parse(ROOT / "sitemap.xml").iterfind(".//{*}loc")]
        expected = []
        for lang in LOCALES:
            for p in (ROOT/lang).glob("*.html"):
                if p.name.startswith("google"):
                    continue
                tags = Tags(read(lang+p.name))
                if any("noindex" in r for r in tags.values("meta", "content", name="robots")):
                    continue
                canon = tags.values("link", "href", rel="canonical")
                self.assertEqual(len(canon), 1, p)
                expected.extend(canon)
        self.assertEqual(len(locs), len(set(locs)))
        self.assertCountEqual(locs, expected)

    def test_task_guidance_stays_in_reader_language(self):
        for lang in LOCALES:
            for page, count in (("videos", 6), ("card", 3)):
                body = read(lang+page+".html").split('class="wyt-reading"', 1)[1].split("</section>", 1)[0]
                hrefs = Tags(body).values("a", "href")
                self.assertEqual(len(hrefs), count)
                for url in hrefs:
                    dest = url[1:] if url.startswith("/") else lang + url
                    self.assertEqual((ROOT/dest).parent, ROOT/lang)
                    self.assertTrue((ROOT/dest).is_file(), url)


    def test_regenerating_retains_adjacent_resources(self):
        # Rendering the English locale follows the same metadata path as the
        # other four translations. A void <link> must not swallow its siblings.
        import build_site_locales as builder
        pages = set(builder.pages_at(ROOT))
        words = builder.dictionary_from(ROOT/"scripts/locale-copy/en.json")
        for name, needed in (("videos.html", ".wyt-reading{"),
                             ("card.html", ".wyt-reading{"),
                             ("index.html", "wyt-support.mjs"),
                             ("start.html", "wanyutong-complete-guide-captions.js")):
            rendered = builder.render_page(ROOT, name, "en", pages, words, {})
            self.assertEqual(rendered.count(needed), 1, name)
            tags = Tags(rendered)
            self.assertEqual(len(tags.values("link", "href", rel="canonical")), 1)
            self.assertEqual(len(tags.values("link", "href", rel="alternate")), 7)
            self.assertEqual(rendered.count("/assets/wanyutong-locale-menu.js"), 1)
