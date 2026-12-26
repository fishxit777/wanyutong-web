"""Offline regression for truthful editorial updates; no live ad/LINE/payment calls."""

from __future__ import annotations

import json
import re
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPDATE = "2026-11-10"
GUIDE_REVISION = "2026-12-26"
MERGED = "blog-image-ocr-checklist.html"
DESTINATION = "blog-image-ocr-translation.html"
GUIDES = (
    "blog-line-bot-first-setup.html", "blog-language-settings.html",
    "blog-line-group-translation.html", "blog-group-translation-checklist.html",
    "blog-foreign-worker-communication.html", "blog-translation-quality-checklist.html",
    "blog-image-ocr-translation.html", "blog-free-paid-plans.html",
)
SCENARIO_GUIDES = (
    "blog-factory-line-translation.html", "blog-construction-line-translation.html",
    "blog-caregiver-line-translation.html", "blog-restaurant-foreign-worker-translation.html",
    "blog-foreign-worker-safety-law.html",
)


class VisibleContent(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.text = []
        self.anchors = []
        self.hidden_depth = 0
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag in ("script", "style"):
            self.hidden_depth += 1
        if tag == "a":
            self.anchors.append(values.get("href", ""))

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden_depth = max(0, self.hidden_depth - 1)

    def handle_data(self, data):
        if not self.hidden_depth:
            self.text.append(data)


class ContentRefreshTests(unittest.TestCase):
    def test_localized_commands_terms_and_disclosures(self):
        for folder in ("", "zh-cn", "en", "id", "ko", "ja"):
            with self.subTest(folder=folder):
                path = ROOT / folder
                features = (path / "features.html").read_text(encoding="utf-8")
                terms = (path / "terms.html").read_text(encoding="utf-8")
                privacy = (path / "privacy.html").read_text(encoding="utf-8")
                for attribute, term in enumerate(("說明", "狀態", "摘要", "報表"), 1):
                    self.assertRegex(features, rf'id="secretary-step-{attribute}-command"[^>]*>\s*@祕書 {term}\s*<')
                for section, expected in (("tos", 8), ("privacy", 7)):
                    body = terms.split(f'id="acc-{section}"', 1)[1].split("</div>", 1)[0]
                    self.assertEqual(body.count("<strong>"), expected)
                    if section == "tos":
                        self.assertIn("50", body.split("</p>", 1)[0])
                for name in ("IndexedDB", "Cloudflare", "Render", "Google"):
                    self.assertIn(name, privacy)
                self.assertNotRegex(privacy, r'<(?:script|iframe)[^>]+src="[^"]*(?:googlesyndication|doubleclick\.net)')

    # Never include full HTML/account metadata in assertion error output.
    def assertIn(self, member, container, msg=None):
        self.assertTrue(member in container, msg or "Expected content fragment missing")

    def assertNotIn(self, member, container, msg=None):
        self.assertFalse(member in container, msg or "Retired fragment remains")

    def assertRegex(self, text, regex, msg=None):
        self.assertTrue(re.search(regex, text), msg or "Expected pattern missing; document suppressed")

    def read(self, name):
        return (ROOT / name).read_text(encoding="utf-8")

    def test_diagrams_are_not_claimed_as_video_captures(self):
        for name in GUIDES + ("blog.html",):
            source = self.read(name)
            with self.subTest(page=name):
                for old in ("畫面取自萬語通實際教學影片", "教學流程中的去識別化操作畫面",
                            "This screen comes from the WanyuTong tutorial"):
                    self.assertNotIn(old, source)
                if "assets/guides/" in source:
                    self.assertRegex(source, r"示意圖|資訊圖")

    def test_updated_guides_separate_document_update_from_live_tests(self):
        for name in GUIDES:
            source = self.read(name)
            visible = " ".join(VisibleContent(source).text)
            with self.subTest(page=name):
                self.assertIn(UPDATE, visible)
                self.assertRegex(visible, r"文件|文案|內容更新|內容與程式核對")
                self.assertRegex(visible, r"(?:非|未|不代表|不是|沒有).*?(?:實測|測試)")
                blocks = re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', source, re.S)
                articles = [json.loads(block) for block in blocks if json.loads(block).get("@type") == "Article"]
                self.assertEqual(1, len(articles))
                expected_update = GUIDE_REVISION if name in GUIDES else UPDATE
                self.assertEqual(expected_update, articles[0]["dateModified"])

    def test_practice_in_all_guide_translations(self):
        for folder in ("", "zh-cn", "en", "id", "ko", "ja"):
            prompts = set()
            for guide in GUIDES + SCENARIO_GUIDES:
                with self.subTest(locale=folder, guide=guide):
                    page = self.read((folder + "/" if folder else "") + guide)
                    self.assertEqual(1, page.count('id="practice-check"'))
                    self.assertEqual(1, page.count('href="#practice-check"'))
                    part = page.split('id="practice-check"', 1)[1].split("</section>", 1)[0]
                    prompts.add(re.search(r"<p>(.+?)</p>", part).group(1))
                    self.assertRegex(part, r"<details><summary>[^<]+</summary><p>[^<]+</p></details>")
                    self.assertNotRegex(part, r"<(?:script|form|iframe|input)\b")
                    self.assertIn('datetime="' + GUIDE_REVISION + '"', page)
                    self.assertRegex(page, r'"dateModified"\s*:\s*"' + GUIDE_REVISION + '"')
                    self.assertNotIn("A0 3", page)
            self.assertEqual(13, len(prompts))

    def test_ocr_checklist_is_consolidated_and_has_no_ads(self):
        source = self.read(MERGED)
        self.assertRegex(source, r'name=["\']robots["\'][^>]*content=["\']noindex,\s*follow')
        self.assertRegex(source, rf'rel=["\']canonical["\'][^>]*href=["\']https://wanyutong.tw/{DESTINATION}')
        self.assertIn(DESTINATION + "#checklist", source)
        for fragment in ("wanyutong-ads", "data-wyt-ad", "pagead2.googlesyndication.com"):
            self.assertNotIn(fragment, source)
        self.assertIn('id="checklist"', self.read(DESTINATION))

    def test_active_internal_links_do_not_send_users_through_merged_page(self):
        for path in ROOT.glob("*.html"):
            source = path.read_text(encoding="utf-8")
            if path.name == MERGED or re.search(r'content=["\']noindex', source):
                continue
            self.assertFalse(any(MERGED in href for href in VisibleContent(source).anchors), path.name)

    def test_sitemap_and_pwa_exclude_redirect_but_keep_main_guide(self):
        sitemap = ET.fromstring(self.read("sitemap.xml"))
        ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        urls = {node.find("s:loc", ns).text: node.find("s:lastmod", ns).text for node in sitemap}
        self.assertNotIn("https://wanyutong.tw/" + MERGED, urls)
        for name in GUIDES + ("editorial.html", "terms.html"):
            expected_update = GUIDE_REVISION if name in GUIDES else UPDATE
            self.assertEqual(expected_update, urls["https://wanyutong.tw/" + name], name)
            if name in GUIDES:
                blocks = re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', self.read(name), re.S)
                self.assertEqual([expected_update], [json.loads(b)["dateModified"] for b in blocks
                                                    if json.loads(b).get("@type") == "Article"], name)
        for name in SCENARIO_GUIDES + ("blog.html", "join.html"):
            self.assertEqual("2026-11-19" if name == "join.html" else GUIDE_REVISION, urls["https://wanyutong.tw/" + name], name)
        for name in ("pricing.html", "faq.html"):
            self.assertEqual("2026-11-18", urls["https://wanyutong.tw/" + name], name)
        worker = self.read("sw.js")
        self.assertIn("20261220-official-line-id", worker)
        self.assertNotIn("'./" + MERGED + "'", worker)
        self.assertIn("'./" + DESTINATION + "'", worker)

    def test_pricing_preserves_amount_and_marks_future_languages(self):
        for name in ("pricing.html", "blog-free-paid-plans.html", "faq.html", "terms.html"):
            source = self.read(name)
            visible = " ".join(VisibleContent(source).text)
            with self.subTest(page=name):
                self.assertRegex(visible, r"2,?500|2500")
                self.assertIn("每群組", visible)
                self.assertIn("台語", visible)
                self.assertIn("客語", visible)
                self.assertRegex(visible, r"不.*(?:已交付|包含|保證|承諾)|尚未.*(?:提供|交付)")
                self.assertNotIn("已完成真實付款測試", source)
        self.assertNotIn("<li>預計開發台語版、客語版</li>", self.read("pricing.html"))

    def test_knowledge_hub_lists_core_and_completed_scenario_guides(self):
        source = self.read("blog.html")
        cards = re.findall(r'<a class="knowledge-card" href="([^"]+)"', source)
        self.assertCountEqual(cards, GUIDES + SCENARIO_GUIDES)
        self.assertIn("核心指南：8 篇", source)
        self.assertIn("情境指南：5 篇", source)
        self.assertNotIn(MERGED, source)
        for name in SCENARIO_GUIDES:
            guide = self.read(name)
            with self.subTest(guide=name):
                self.assertIn('content="index,follow"', guide)
                self.assertNotIn("內容重新整理中", guide)
                self.assertNotRegex(guide, r"wanyutong-ads|googlesyndication|data-wyt-ad")


if __name__ == "__main__":
    unittest.main()
