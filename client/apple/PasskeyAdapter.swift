import AuthenticationServices
import CryptoKit
import Foundation
#if os(iOS)
import Flutter
import UIKit
#else
import FlutterMacOS
import AppKit
#endif

final class PasskeyAdapter: NSObject, ASAuthorizationControllerDelegate,
  ASAuthorizationControllerPresentationContextProviding {
  private var controller: ASAuthorizationController?
  private var pending: FlutterResult?
  private var excludedCredentialID: Data?
  private var anchor: ASPresentationAnchor?
  private let channel: FlutterMethodChannel

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: "cryptofile/passkeys", binaryMessenger: messenger)
    super.init()
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else {
        result(FlutterError(code: "unavailable", message: "Passkeys unavailable", details: nil))
        return
      }
      switch call.method {
      case "available":
        #if compiler(>=6.0)
        if #available(iOS 18.0, macOS 15.0, *) { result(true) } else { result(false) }
        #else
        result(false)
        #endif
      case "cancel":
        if #available(iOS 18.0, macOS 15.0, *), let controller = self.controller {
          controller.cancel()
          self.finish(FlutterError(code: "cancelled", message: "Passkey request cancelled", details: nil))
        }
        result(nil)
      case "create", "get":
        self.start(call, result: result)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func start(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard controller == nil else {
      result(FlutterError(code: "in_progress", message: "Passkey request already in progress", details: nil))
      return
    }
    #if compiler(>=6.0)
    guard #available(iOS 18.0, macOS 15.0, *) else {
      result(FlutterError(code: "unavailable", message: "Passkeys unavailable", details: nil)); return
    }
    do {
      guard let json = call.arguments as? String, let data = json.data(using: .utf8),
        let options = try JSONSerialization.jsonObject(with: data) as? [String: Any],
        let challenge = decode(options["challenge"]), !challenge.isEmpty else { throw InvalidRequest() }
      let (requests, excludedID) = try Self.requests(for: call.method, options: options, challenge: challenge)
      #if os(iOS)
      let window = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        .first(where: { $0.activationState == .foregroundActive })?.keyWindow
      #else
      let window = NSApplication.shared.keyWindow
      #endif
      guard let window = window else {
        result(FlutterError(code: "unavailable", message: "No active window", details: nil)); return
      }
      anchor = window
      pending = result
      excludedCredentialID = excludedID
      let auth = ASAuthorizationController(authorizationRequests: requests)
      controller = auth
      auth.delegate = self
      auth.presentationContextProvider = self
      auth.performRequests()
    } catch {
      result(FlutterError(code: "invalid_request", message: "Invalid or unsupported passkey request", details: nil))
    }
    #else
    result(FlutterError(code: "unavailable", message: "Passkeys unavailable", details: nil))
    #endif
  }

  #if compiler(>=6.0)
  @available(iOS 18.0, macOS 15.0, *)
  static func requests(for method: String, options: [String: Any], challenge: Data) throws -> ([ASAuthorizationRequest], Data?) {
    typealias KeyDescriptor = ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor
    var requests: [ASAuthorizationRequest] = []
    var excludedID: Data?
    if method == "create" {
      guard let rp = options["rp"] as? [String: Any], let rpID = rp["id"] as? String, !rpID.isEmpty,
        let user = options["user"] as? [String: Any], let name = user["name"] as? String,
        let userID = decode(user["id"]), !userID.isEmpty else { throw InvalidRequest() }
      if let excluded = options["excludeCredentials"] {
        guard let list = excluded as? [[String: Any]], list.count <= 1 else { throw InvalidRequest() }
        if let item = list.first {
          guard item["type"] as? String == "public-key", let id = decode(item["id"]), !id.isEmpty else { throw InvalidRequest() }
          excludedID = id
        }
      }
      let registration = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
        .createCredentialRegistrationRequest(challenge: challenge, name: name, userID: userID)
      registration.userVerificationPreference = .required
      registration.prf = .checkForSupport
      requests.append(registration)
      #if compiler(>=6.3)
      if #available(iOS 26.4, macOS 26.4, *) {
        let key = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
          .createCredentialRegistrationRequest(challenge: challenge,
            displayName: user["displayName"] as? String ?? name, name: name, userID: userID)
        key.credentialParameters = [.init(algorithm: .ES256)]
        key.residentKeyPreference = .required
        key.userVerificationPreference = .required
        key.prf = .checkForSupport
        if let id = excludedID {
          key.excludedCredentials = [.init(credentialID: id, transports: KeyDescriptor.Transport.allSupported)]
        }
        requests.append(key)
      }
      #endif
    } else {
      guard let rpID = options["rpId"] as? String, !rpID.isEmpty,
        let extensions = options["extensions"] as? [String: Any],
        let prf = extensions["prf"] as? [String: Any],
        let eval = prf["eval"] as? [String: Any], let salt = decode(eval["first"]),
        !salt.isEmpty, eval["second"] == nil, prf["evalByCredential"] == nil else { throw InvalidRequest() }
      let assertion = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
        .createCredentialAssertionRequest(challenge: challenge)
      assertion.userVerificationPreference = .required
      if let allowed = options["allowCredentials"] {
        guard let list = allowed as? [[String: Any]] else { throw InvalidRequest() }
        assertion.allowedCredentials = try list.map { item in
          guard item["type"] as? String == "public-key", let id = decode(item["id"]), !id.isEmpty else { throw InvalidRequest() }
          return ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: id)
        }
      }
      assertion.prf = .inputValues(.init(saltInput1: salt))
      requests.append(assertion)
      #if compiler(>=6.3)
      if #available(iOS 26.4, macOS 26.4, *) {
        let key = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: rpID)
          .createCredentialAssertionRequest(challenge: challenge)
        key.userVerificationPreference = .required
        key.allowedCredentials = assertion.allowedCredentials.map {
          .init(credentialID: $0.credentialID, transports: KeyDescriptor.Transport.allSupported)
        }
        key.prf = assertion.prf
        requests.append(key)
      }
      #endif
    }
    return (requests, excludedID)
  }

  @available(iOS 18.0, macOS 15.0, *)
  private func prfOutput(_ assertion: ASAuthorizationPublicKeyCredentialAssertion) -> SymmetricKey? {
    #if compiler(>=6.3)
    if #available(iOS 26.4, macOS 26.4, *),
      let key = assertion as? ASAuthorizationSecurityKeyPublicKeyCredentialAssertion {
      return key.prf?.first
    }
    #endif
    return (assertion as? ASAuthorizationPlatformPublicKeyCredentialAssertion)?.prf?.first
  }
  #endif

  func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
    return anchor!
  }

  func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
    guard controller === self.controller else { return }
    #if compiler(>=6.0)
    if #available(iOS 18.0, macOS 15.0, *) {
      var response: [String: Any]
      var extensions: [String: Any] = [:]
      let id: Data
      if let registration = authorization.credential as? ASAuthorizationPublicKeyCredentialRegistration,
        let attestation = registration.rawAttestationObject {
        id = registration.credentialID
        guard id != excludedCredentialID else {
          finish(FlutterError(code: "invalid_request", message: "Credential excluded", details: nil)); return
        }
        response = ["clientDataJSON": encode(registration.rawClientDataJSON), "attestationObject": encode(attestation)]
      } else if let assertion = authorization.credential as? ASAuthorizationPublicKeyCredentialAssertion,
        let output = prfOutput(assertion) {
        id = assertion.credentialID
        response = ["clientDataJSON": encode(assertion.rawClientDataJSON),
                    "authenticatorData": encode(assertion.rawAuthenticatorData), "signature": encode(assertion.signature)]
        extensions = ["prf": ["results": ["first": encode(output.withUnsafeBytes { Data($0) })]]]
      } else {
        finish(FlutterError(code: "authentication_failed", message: "Passkey response incomplete", details: nil)); return
      }
      let value: [String: Any] = ["type": "public-key", "id": encode(id), "rawId": encode(id),
                                  "response": response, "clientExtensionResults": extensions]
      if let data = try? JSONSerialization.data(withJSONObject: value), let json = String(data: data, encoding: .utf8) {
        finish(json); return
      }
    }
    #endif
    finish(FlutterError(code: "authentication_failed", message: "Passkey response incomplete", details: nil))
  }

  func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
    guard controller === self.controller else { return }
    let cancelled = (error as? ASAuthorizationError)?.code == .canceled
    finish(FlutterError(code: cancelled ? "cancelled" : "authentication_failed", message: "Passkey request failed", details: nil))
  }

  private func finish(_ value: Any?) {
    let result = pending
    pending = nil
    excludedCredentialID = nil
    controller = nil
    anchor = nil
    result?(value)
  }
}

private struct InvalidRequest: Error {}

private func decode(_ value: Any?) -> Data? {
  guard let text = value as? String, !text.isEmpty,
    text.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else { return nil }
  var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
  base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
  guard let data = Data(base64Encoded: base64), encode(data) == text else { return nil }
  return data
}

private func encode(_ data: Data) -> String {
  data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}
