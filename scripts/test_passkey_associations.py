import io
import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import passkey_associations as tool


class Response(io.BytesIO):
    def __init__(self, doc, mime="application/json", status=200):
        super().__init__(json.dumps(doc).encode())
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = mime


class AssociationsTest(unittest.TestCase):
    fingerprint = ":".join(["ab"] * 32)
    prefix = "ABC1234567"

    def test_documents_are_minimal_and_independent(self):
        docs = tool.documents(self.fingerprint, self.prefix)
        self.assertEqual(docs[tool.ANDROID], [{
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": {"namespace": "android_app", "package_name": tool.APP,
                       "sha256_cert_fingerprints": [self.fingerprint.upper()]},
        }])
        self.assertEqual(docs[tool.APPLE], {"webcredentials": {"apps": [self.prefix + "." + tool.APP]}})
        self.assertEqual(list(tool.documents(None, self.prefix)), [tool.APPLE])
        self.assertEqual(list(tool.documents(self.fingerprint, None)), [tool.ANDROID])

    def test_invalid_inputs(self):
        for fingerprint, prefix in [(None, None), ("AA", None), (None, "bad"), (None, "ABC1234567\n")]:
            with self.subTest(fingerprint=fingerprint, prefix=prefix), self.assertRaises(ValueError):
                tool.documents(fingerprint, prefix)

    def test_generate_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            args = ["generate", "--output", root, "--android-sha256", self.fingerprint]
            self.assertEqual(tool.main(args), 0)
            path = Path(root) / ".well-known" / tool.ANDROID
            self.assertEqual(json.loads(path.read_text()), tool.documents(self.fingerprint, None)[tool.ANDROID])
            self.assertEqual(tool.main(args), 1)
            self.assertFalse((path.parent / tool.APPLE).exists())

    def test_verify_requires_exact_json_mime_and_status(self):
        doc = tool.documents(self.fingerprint, None)[tool.ANDROID]
        with patch.object(tool, "build_opener") as opener:
            opener.return_value.open.return_value = Response(doc, "application/json; charset=utf-8")
            tool.verify(tool.ANDROID, doc)
            opener.return_value.open.assert_called_with(
                f"https://{tool.HOST}/.well-known/{tool.ANDROID}", timeout=15)
            for response in (Response(doc, "text/plain"), Response(doc, "application/octet-stream"),
                             Response(doc, status=201), Response({}, "application/json")):
                opener.return_value.open.return_value = response
                with self.assertRaises(ValueError):
                    tool.verify(tool.ANDROID, doc)

    def test_apple_checks_origin_and_cdn_independently(self):
        doc = tool.documents(None, self.prefix)[tool.APPLE]
        origin = f"https://{tool.HOST}/.well-known/{tool.APPLE}"
        cdn = f"https://app-site-association.cdn-apple.com/a/v1/{tool.HOST}"
        with patch.object(tool, "build_opener") as opener:
            for mime in ("application/json", "application/octet-stream"):
                opener.return_value.open.side_effect = [Response(doc, mime), Response(doc)]
                tool.verify(tool.APPLE, doc)
                self.assertEqual(opener.return_value.open.call_args_list[-2:],
                                 [unittest.mock.call(origin, timeout=15), unittest.mock.call(cdn, timeout=15)])
            for origin_response, cdn_response in (
                (Response({}, "application/octet-stream"), Response(doc)),
                (Response(doc, "text/plain"), Response(doc)),
                (Response(doc), Response({"webcredentials": {"apps": []}})),
                (Response(doc), Response(doc, "application/octet-stream")),
                (Response(doc), Response(doc, status=201)),
            ):
                opener.return_value.open.side_effect = [origin_response, cdn_response]
                with self.assertRaises(ValueError):
                    tool.verify(tool.APPLE, doc)
            opener.return_value.open.side_effect = [Response(doc), HTTPError(cdn, 302, "Found", {}, None)]
            self.assertEqual(tool.main(["verify", "--apple-prefix", self.prefix]), 1)

    def test_redirect_is_not_followed(self):
        handler = tool.NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.invalid"))
        with patch.object(tool, "build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError("url", 302, "Found", {}, None)
            self.assertEqual(tool.main(["verify", "--apple-prefix", self.prefix]), 1)


if __name__ == "__main__":
    unittest.main()
