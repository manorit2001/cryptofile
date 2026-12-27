import datetime
import hashlib
import unittest

from ios_release_validate import BUNDLE, DOMAIN, validate


class ReleaseValidationTest(unittest.TestCase):
    def setUp(self):
        self.team = "ABCDE12345"
        self.client = "12345-example.apps.googleusercontent.com"
        self.cert = b"certificate"
        self.fingerprint = hashlib.sha256(self.cert).hexdigest().upper()
        self.info = {"CFBundleIdentifier": BUNDLE}
        self.profile = {
            "ExpirationDate": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(days=1),
            "TeamIdentifier": [self.team], "Platform": ["iOS"],
            "DeveloperCertificates": [self.cert],
            "Entitlements": {"application-identifier": self.team + "." + BUNDLE,
                             "com.apple.developer.team-identifier": self.team,
                             "get-task-allow": False,
                             "com.apple.developer.associated-domains": [DOMAIN],
                             "com.apple.developer.nfc.readersession.formats": ["TAG"]},
        }

    def check(self):
        return validate(self.profile, self.info, self.team, self.client, self.fingerprint)

    def test_valid(self):
        self.assertEqual(self.check()["application-identifier"], self.team + "." + BUNDLE)

    def test_profile_wildcard_does_not_expand_signed_domains(self):
        self.profile["Platform"] = ["iOS", "visionOS"]
        key = "com.apple.developer.associated-domains"
        self.profile["Entitlements"][key] = ["*"]
        self.assertEqual(self.check()[key], [DOMAIN])

    def test_reject_invalid_metadata(self):
        mutations = [
            lambda: self.profile.update(ExpirationDate=datetime.datetime(2000, 1, 1)),
            lambda: self.profile.update(TeamIdentifier=["OTHER12345"]),
            lambda: self.profile.update(Platform=["macOS"]),
            lambda: self.profile.update(ProvisionsAllDevices=True),
            lambda: self.profile["Entitlements"].update({"com.apple.developer.nfc.readersession.formats": "TAG"}),
            lambda: self.profile.update(ProvisionedDevices=["device"]),
            lambda: self.profile["Entitlements"].update({"get-task-allow": True}),
            lambda: self.profile["Entitlements"].update({"application-identifier": self.team + ".*"}),
            lambda: self.profile["Entitlements"].update({"com.apple.developer.associated-domains": []}),
            lambda: self.profile["Entitlements"].update({"com.apple.developer.nfc.readersession.formats": []}),
            lambda: self.info.update(CFBundleIdentifier="wrong"),
            lambda: setattr(self, "fingerprint", "A" * 64),
            lambda: setattr(self, "client", "bad"),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.setUp()
                mutate()
                with self.assertRaises(ValueError):
                    self.check()


if __name__ == "__main__":
    unittest.main()
