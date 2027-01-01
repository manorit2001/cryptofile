#!/usr/bin/env python3
"""Validate release provisioning metadata without executing the app."""
import datetime
import hashlib
import os
import plistlib
import re
import sys

BUNDLE = "org.cryptofile.cryptofile"
DOMAIN = "webcredentials:cryptofile-app.github.io"


def validate(profile, info, team, client_id, fingerprint):
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("Invalid Apple team ID")
    if not re.fullmatch(r"[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com", client_id):
        raise ValueError("Invalid Google iOS client ID")
    if not re.fullmatch(r"[0-9A-F]{64}", fingerprint):
        raise ValueError("Invalid certificate SHA-256")
    expiry = profile.get("ExpirationDate")
    if not isinstance(expiry, datetime.datetime) or expiry.replace(tzinfo=datetime.timezone.utc) <= datetime.datetime.now(datetime.timezone.utc):
        raise ValueError("Profile missing or expired")
    ent = profile.get("Entitlements", {})
    if (profile.get("TeamIdentifier") != [team] or
        ent.get("com.apple.developer.team-identifier") != team or
        ent.get("application-identifier") != team + "." + BUNDLE or
        ent.get("get-task-allow") is not False or
        "ProvisionedDevices" in profile or profile.get("ProvisionsAllDevices") or
        not isinstance(profile.get("Platform"), list) or "iOS" not in profile["Platform"]):
        raise ValueError("Profile is not an App Store distribution profile for this team and app")
    certificates = profile.get("DeveloperCertificates", [])
    if not any(hashlib.sha256(cert).hexdigest().upper() == fingerprint for cert in certificates):
        raise ValueError("Certificate is not authorized by profile")
    domains = ent.get("com.apple.developer.associated-domains")
    formats = ent.get("com.apple.developer.nfc.readersession.formats")
    # A profile can authorize all domains; the signed app only requests its own.
    if (not isinstance(domains, list) or not any(d in domains for d in (DOMAIN, "*")) or
            not isinstance(formats, list) or "TAG" not in formats):
        raise ValueError("Profile missing required capabilities")
    if info.get("CFBundleIdentifier") != BUNDLE:
        raise ValueError("Unexpected bundle identifier")
    return {"application-identifier": team + "." + BUNDLE,
            "com.apple.developer.team-identifier": team,
            "get-task-allow": False,
            "com.apple.developer.associated-domains": [DOMAIN],
            "com.apple.developer.nfc.readersession.formats": ["TAG"]}


def main():
    profile_path, info_path, entitlements_path = sys.argv[1:]
    with open(profile_path, "rb") as f:
        profile = plistlib.load(f)
    with open(info_path, "rb") as f:
        info = plistlib.load(f)
    entitlements = validate(profile, info, os.environ["APPLE_TEAM_ID"], os.environ["GOOGLE_IOS_CLIENT_ID"], os.environ["APPLE_CERT_SHA256"].replace(":", "").upper())
    with open(entitlements_path, "wb") as f:
        plistlib.dump(entitlements, f)


if __name__ == "__main__":
    main()
