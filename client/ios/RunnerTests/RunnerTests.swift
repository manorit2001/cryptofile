import AuthenticationServices
import Testing
import UIKit
@testable import Runner

#if compiler(>=6.0)
struct RunnerTests {
  @Test func passkeyRequests() throws {
    guard #available(iOS 18.0, *) else { return }
    let challenge = Data(repeating: 42, count: 32)
    let credentials = [["type": "public-key", "id": "AQ"]]
    let (create, excluded) = try PasskeyAdapter.requests(for: "create", options: [
      "rp": ["id": "example.com"], "user": ["name": "user", "id": "Ag"],
      "excludeCredentials": credentials,
    ], challenge: challenge)
    let (get, _) = try PasskeyAdapter.requests(for: "get", options: [
      "rpId": "example.com", "allowCredentials": credentials,
      "extensions": ["prf": ["eval": ["first": "Aw"]]],
    ], challenge: challenge)
    #expect(excluded == Data([1]))
    #expect(create.first is ASAuthorizationPlatformPublicKeyCredentialRegistrationRequest)
    #expect(get.first is ASAuthorizationPlatformPublicKeyCredentialAssertionRequest)
    #if compiler(>=6.3)
    if #available(iOS 26.4, *) {
      let registration = try #require(create.last as? ASAuthorizationSecurityKeyPublicKeyCredentialRegistrationRequest)
      let assertion = try #require(get.last as? ASAuthorizationSecurityKeyPublicKeyCredentialAssertionRequest)
      #expect(registration.relyingPartyIdentifier == "example.com")
      #expect(assertion.relyingPartyIdentifier == "example.com")
      #expect(registration.challenge == challenge)
      #expect(assertion.challenge == challenge)
      #expect(registration.userVerificationPreference == .required)
      #expect(assertion.userVerificationPreference == .required)
      #expect(registration.residentKeyPreference == .required)
      #expect(registration.excludedCredentials.first?.credentialID == Data([1]))
      #expect(assertion.allowedCredentials.first?.credentialID == Data([1]))
      #expect(registration.prf != nil)
      #expect(assertion.prf?.inputValues?.saltInput1 == Data([3]))
      return
    }
    #endif
    #expect(create.count == 1)
    #expect(get.count == 1)
  }
}
#endif
