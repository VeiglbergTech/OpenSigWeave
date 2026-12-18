"""Resource-cache and asset-delivery regression checks."""
import pathlib
import re
import unittest
from core.static_assets import STATIC_ROOT, static_asset_revision

ROOT=pathlib.Path(__file__).resolve().parents[1]

class StaticAssetTests(unittest.TestCase):
    def test_revision(self):
        self.assertRegex(static_asset_revision(),r"^[0-9a-f]{16}$")
        self.assertEqual(static_asset_revision(),static_asset_revision())
        self.assertTrue((STATIC_ROOT/"js"/"portal.js").is_file())

    def test_template_revisions_and_self_hosting(self):
        for name in ("index","login","setup","error"):
            source=(ROOT/"templates"/f"{name}.html").read_text()
            paths=re.findall(r'/static/(?:js|css|vendor)/[^"]+',source)
            self.assertTrue(paths,name)
            self.assertTrue(all(p.endswith("?v={{ static_version() }}") for p in paths),
                            f"{name}: static URLs must have exactly one content-hash revision")
            self.assertTrue(all(p.count("?v=") == 1 for p in paths),
                            f"{name}: duplicate revision parameters bypass immutable caching")
        source=(ROOT/"templates"/"index.html").read_text()
        self.assertIn('data-static-version="{{ static_version() }}"',source)
        self.assertNotIn("cdn.jsdelivr.net",source)

    def test_private_api_and_protected_cache_policy(self):
        source=(ROOT/"src/main.py").read_text()
        self.assertIn('request.query_params.get("v") == static_asset_revision()',source)
        self.assertIn('response.headers["Cache-Control"] = "no-store, private"',source)
        self.assertIn('GZipMiddleware, minimum_size=1024',source)
        self.assertIn('ETag',source)

    def test_noncritical_head_helpers_deferred_in_dependency_order(self):
        source=(ROOT/"templates"/"index.html").read_text(encoding="utf-8")
        scripts=re.findall(r'<script(?:\s+defer)?\s+src="([^"]+)"',source)
        for script in ("email-zoom.js", "editor-assets.js"):
            self.assertIn(f'<script defer src="/static/js/{script}?v={{{{ static_version() }}}}"',source)
            self.assertNotIn(f'<script src="/static/js/{script}?v=',source)
        self.assertIn('<script defer src="/static/vendor/alpine/3.17.5/cdn.min.js',source)
        self.assertLess(scripts.index("/static/js/editor-assets.js?v={{ static_version() }}"),
                        scripts.index("/static/vendor/alpine/3.17.5/cdn.min.js?v={{ static_version() }}"))
        # Theme is intentionally synchronous to avoid a light/dark flash.
        self.assertIn('<script src="/static/js/theme.js?v={{ static_version() }}"',source)
        self.assertIn('<script src="/static/js/portal.js?v={{ static_version() }}"',source)

    def test_bundled_svg_is_the_runtime_branding_source(self):
        from xml.etree import ElementTree
        logo = ROOT / "branding" / "logo.svg"
        self.assertEqual(ElementTree.parse(logo).getroot().tag,
                         "{http://www.w3.org/2000/svg}svg")
        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertIn("COPY branding/logo.svg ./logo.svg", dockerfile)
        self.assertNotIn("COPY branding/logo.png", dockerfile)
        self.assertNotIn("/assets/logo.png", dockerfile)
        script = (ROOT / "scripts" / "build_frontend_assets.cjs").read_text()
        self.assertIn('path.join(root,"logo.svg")', script)
        self.assertIn('path.join(out,"favicon.png")', script)

    def test_readme_banner_is_documentation_only(self):
        banner = ROOT / "branding" / "banner.png"
        with banner.open("rb") as image:
            self.assertEqual(image.read(8), b"\x89PNG\r\n\x1a\n")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn('src="branding/banner.png"', readme)
        self.assertNotIn('src="branding/logo.svg"', readme)
        self.assertIn("branding/banner.png", (ROOT / ".dockerignore").read_text().splitlines())

    def test_only_public_assets_minified(self):
        script=(ROOT/"scripts"/"build_frontend_assets.cjs").read_text()
        self.assertIn("minifyIdentifiers:false",script)
        self.assertIn("favicon.png",script)
        self.assertNotIn("signature-assets",script)
