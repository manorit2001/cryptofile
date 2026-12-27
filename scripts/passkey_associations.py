#!/usr/bin/env python3
"""Generate or verify production passkey association documents."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, build_opener

HOST = "cryptofile-app.github.io"
APP = "org.cryptofile.cryptofile"
ANDROID = "assetlinks.json"
APPLE = "apple-app-site-association"


def documents(fingerprint, prefix):
    result = {}
    if fingerprint is not None:
        if not re.fullmatch(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}", fingerprint):
            raise ValueError("Android fingerprint must contain 32 colon-separated hexadecimal bytes")
        result[ANDROID] = [{
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": {"namespace": "android_app", "package_name": APP,
                       "sha256_cert_fingerprints": [fingerprint.upper()]},
        }]
    if prefix is not None:
        if not re.fullmatch(r"[A-Z0-9]{10}", prefix):
            raise ValueError("Apple app identifier prefix must be 10 uppercase letters or digits")
        result[APPLE] = {"webcredentials": {"apps": [f"{prefix}.{APP}"]}}
    if not result:
        raise ValueError("provide --android-sha256 and/or --apple-prefix")
    return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_response(url, expected, content_types):
    with build_opener(NoRedirect()).open(url, timeout=15) as response:
        if response.status != 200:
            raise ValueError(f"{url}: expected HTTP 200, got {response.status}")
        if response.headers.get_content_type().lower() not in content_types:
            raise ValueError(f"{url}: unexpected Content-Type (expected {', '.join(content_types)})")
        actual = json.load(response)
    if actual != expected:
        raise ValueError(f"{url}: associations do not exactly match publisher inputs")
    print(f"Verified {url}")


def verify(name, expected):
    url = f"https://{HOST}/.well-known/{name}"
    content_types = ("application/json", "application/octet-stream") if name == APPLE else ("application/json",)
    verify_response(url, expected, content_types)
    if name == APPLE:
        verify_response(f"https://app-site-association.cdn-apple.com/a/v1/{HOST}",
                        expected, ("application/json",))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "verify"))
    parser.add_argument("--android-sha256", help="installed app signing certificate SHA-256 fingerprint")
    parser.add_argument("--apple-prefix", help="signed app identifier prefix (10 uppercase letters/digits)")
    parser.add_argument("--output", type=Path, help="site root for generate; files go in .well-known")
    args = parser.parse_args(argv)
    try:
        docs = documents(args.android_sha256, args.apple_prefix)
        if args.action == "generate":
            if args.output is None:
                parser.error("generate requires --output SITE_ROOT")
            directory = args.output / ".well-known"
            directory.mkdir(parents=True, exist_ok=True)
            # Exclusive creation avoids silently replacing existing site content.
            for name in docs:
                if (directory / name).exists():
                    raise FileExistsError(f"{directory / name} already exists")
            for name, doc in docs.items():
                with (directory / name).open("x", encoding="utf-8") as out:
                    json.dump(doc, out, indent=2)
                    out.write("\n")
                print(f"Wrote {directory / name}")
        else:
            if args.output is not None:
                parser.error("--output is only valid for generate")
            for name, doc in docs.items():
                verify(name, doc)
    except (ValueError, OSError, HTTPError, URLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
