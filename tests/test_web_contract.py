"""Static contract checks for the Whisper-1 demo visualiser (slice C).

These checks do not execute JavaScript; they pin the page structure,
the research-toy banner, the no-external-resources rule, and the
presence of the real in-browser construction pieces. Cryptographic
correctness is covered by the in-page RFC 8439 / RFC 4231 self-checks
and by cross-checking against the Python reference at integration.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"

BANNER_PHRASES = (
    "Research toy",
    "do not use in production",
    "novel crypto is guilty",
    "until proven innocent",
)

REQUIRED_IDS = (
    "banner",
    "loading",
    "app",
    "status",
    "key-input",
    "generate-key-btn",
    "nonce-input",
    "generate-nonce-btn",
    "plaintext-input",
    "ad-input",
    "encrypt-btn",
    "input-error",
    "steps-output",
    "blob-output",
    "copy-blob-btn",
    "decrypt-blob-input",
    "decrypt-btn",
    "tamper-btn",
    "decrypt-output",
    "decrypt-error",
    "reuse-toggle",
    "reuse-panel",
    "reuse-pt-a",
    "reuse-pt-b",
    "reuse-run-btn",
    "reuse-output",
    "selftest-summary",
    "selftest-output",
)

REQUIRED_JS_FUNCTIONS = (
    "bytesToHex",
    "hexToBytes",
    "chacha20Block",
    "chacha20Xor",
    "chacha20Keystream",
    "poly1305Tag",
    "hmacSha256",
    "whisperEncrypt",
    "whisperDecrypt",
    "runSelfTests",
)


def read(path):
    return path.read_text(encoding="utf-8")


class TestWebFilesExist(unittest.TestCase):
    def test_web_files_exist(self):
        for name in ("index.html", "whisper.css", "whisper.js"):
            self.assertTrue((WEB / name).is_file(), f"web/{name} missing")

    def test_root_index_redirects_to_web(self):
        html = read(ROOT / "index.html")
        self.assertIn('http-equiv="refresh"', html)
        self.assertIn("url=web/", html)
        self.assertIn('href="web/"', html)


class TestBannerAndLoading(unittest.TestCase):
    def test_banner_present(self):
        html = read(WEB / "index.html")
        for phrase in BANNER_PHRASES:
            self.assertIn(phrase, html)

    def test_loading_state_and_noscript(self):
        html = read(WEB / "index.html")
        self.assertIn('id="loading"', html)
        self.assertIn("<noscript>", html)

    def test_status_not_colour_only(self):
        # Pass/fail and rejection are conveyed with text symbols + words.
        js = read(WEB / "whisper.js")
        for marker in ("✓ PASS", "✗ FAIL", "✗ Rejected", "InvalidTag"):
            self.assertIn(marker, js)
        html = read(WEB / "index.html")
        self.assertIn('aria-live="polite"', html)
        self.assertIn('role="alert"', html)


class TestNoExternalResources(unittest.TestCase):
    def test_no_external_urls(self):
        for name in ("index.html", "whisper.css", "whisper.js"):
            text = read(WEB / name)
            self.assertNotRegex(text, r"https?://", f"external URL in {name}")
            self.assertNotRegex(text, r"""(?:src|href)\s*=\s*["']//""",
                                f"protocol-relative URL in {name}")
            self.assertNotIn("@import", text, f"CSS import in {name}")
            self.assertNotIn("url(", text, f"CSS url() in {name}")

    def test_only_local_assets_referenced(self):
        html = read(WEB / "index.html")
        self.assertIn('href="whisper.css"', html)
        self.assertIn('src="whisper.js"', html)
        refs = re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", html)
        for ref in refs:
            self.assertFalse(ref.startswith(("http", "//", "/")),
                             f"non-local reference {ref!r}")


class TestRequiredElements(unittest.TestCase):
    def test_required_ids_present(self):
        html = read(WEB / "index.html")
        for element_id in REQUIRED_IDS:
            self.assertIn(f'id="{element_id}"', html,
                          f"missing element id {element_id}")

    def test_labels_for_inputs(self):
        html = read(WEB / "index.html")
        for element_id in ("key-input", "nonce-input", "plaintext-input",
                           "ad-input", "decrypt-blob-input",
                           "reuse-pt-a", "reuse-pt-b"):
            self.assertIn(f'for="{element_id}"', html,
                          f"missing label for {element_id}")

    def test_tamper_and_reuse_controls(self):
        html = read(WEB / "index.html")
        self.assertIn("Tamper", html)
        self.assertIn('type="checkbox"', html)  # nonce-reuse toggle


class TestJsImplementation(unittest.TestCase):
    def test_required_functions_present(self):
        js = read(WEB / "whisper.js")
        for fn in REQUIRED_JS_FUNCTIONS:
            self.assertRegex(js, rf"(?:async\s+)?function\s+{fn}\s*\(",
                             f"missing function {fn}")

    def test_construction_domain_strings(self):
        js = read(WEB / "whisper.js")
        for label in ('"whisper/v1/siv"', '"whisper/v1/enc"',
                      '"whisper/v1/echo"', '"siv"', '"msg"', '"echo"',
                      '"expand 32-byte k"'):
            self.assertIn(label, js)

    def test_webcrypto_hmac_and_bigint_poly1305(self):
        js = read(WEB / "whisper.js")
        self.assertIn("crypto.subtle", js)
        self.assertIn('"HMAC"', js)
        self.assertIn('"SHA-256"', js)
        self.assertIn("BigInt", js)          # Poly1305 arithmetic
        self.assertIn("1n << 130n", js)      # Poly1305 prime 2^130 - 5

    def test_rfc_self_checks_embedded(self):
        js = read(WEB / "whisper.js")
        self.assertIn("RFC 8439", js)
        self.assertIn("RFC 4231", js)
        # RFC 8439 section 2.5.2 Poly1305 expected tag.
        self.assertIn("a8061dc1305136c6c22b8baf0c0127a9", js)

    def test_no_eval_or_dynamic_code(self):
        js = read(WEB / "whisper.js")
        self.assertNotIn("eval(", js)
        self.assertNotIn("new Function", js)


class TestCssAccessibility(unittest.TestCase):
    def test_reduced_motion_and_focus_visible(self):
        css = read(WEB / "whisper.css")
        self.assertIn("prefers-reduced-motion", css)
        self.assertIn(":focus-visible", css)

    def test_dark_mode_support(self):
        css = read(WEB / "whisper.css")
        self.assertIn("prefers-color-scheme: dark", css)


if __name__ == "__main__":
    unittest.main()
