import AuthenticationServices
import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var oauthSession: ASWebAuthenticationSession?
  private var oauthSessionID: UUID?
  private weak var oauthWindow: UIWindow?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let channel = FlutterMethodChannel(
      name: "cryptofile/oauth", binaryMessenger: engineBridge.applicationRegistrar.messenger()
    )
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else {
        result(FlutterError(code: "unavailable", message: "Authentication unavailable", details: nil))
        return
      }
      switch call.method {
      case "authorize":
        self.authorize(call.arguments, result: result)
      case "cancel":
        self.oauthSession?.cancel()
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }
}

extension AppDelegate: ASWebAuthenticationPresentationContextProviding {
  func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
    return oauthWindow ?? ASPresentationAnchor()
  }

  private func authorize(_ arguments: Any?, result: @escaping FlutterResult) {
    guard oauthSession == nil else {
      result(FlutterError(code: "in_progress", message: "Authentication already in progress", details: nil))
      return
    }
    guard let urlString = arguments as? String,
      let components = URLComponents(string: urlString),
      components.scheme == "https", components.host == "accounts.google.com",
      components.port == nil, components.user == nil, components.password == nil,
      components.path == "/o/oauth2/v2/auth", components.fragment == nil,
      let items = components.queryItems,
      items.filter({ $0.name == "client_id" }).count == 1,
      items.filter({ $0.name == "redirect_uri" }).count == 1,
      let clientID = items.first(where: { $0.name == "client_id" })?.value,
      clientID.range(of: #"^[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$"#,
                     options: .regularExpression) != nil,
      let prefix = clientID.components(separatedBy: ".").first,
      let redirect = items.first(where: { $0.name == "redirect_uri" })?.value,
      redirect == "com.googleusercontent.apps.\(prefix):/oauth2redirect",
      let url = components.url
    else {
      result(FlutterError(code: "invalid_request", message: "Invalid authorization request", details: nil))
      return
    }

    guard let anchor = UIApplication.shared.connectedScenes
      .compactMap({ $0 as? UIWindowScene })
      .first(where: { $0.activationState == .foregroundActive })?.keyWindow else {
      result(FlutterError(code: "unavailable", message: "No active window", details: nil))
      return
    }
    oauthWindow = anchor
    let scheme = "com.googleusercontent.apps.\(prefix)"
    let sessionID = UUID()
    oauthSessionID = sessionID
    let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme) {
      [weak self] callbackURL, error in
      DispatchQueue.main.async {
        guard let self = self, self.oauthSessionID == sessionID else { return }
        self.oauthSession = nil
        self.oauthSessionID = nil
        if let callbackURL = callbackURL,
          callbackURL.scheme == scheme, callbackURL.host == nil,
          callbackURL.path == "/oauth2redirect" {
          result(callbackURL.absoluteString)
        } else if let error = error as? ASWebAuthenticationSessionError,
          error.code == .canceledLogin {
          result(FlutterError(code: "cancelled", message: "Authentication cancelled", details: nil))
        } else {
          result(FlutterError(code: "authentication_failed", message: "Authentication failed", details: nil))
        }
      }
    }
    session.presentationContextProvider = self
    oauthSession = session
    if !session.start() {
      oauthSession = nil
      oauthSessionID = nil
      result(FlutterError(code: "authentication_failed", message: "Authentication failed", details: nil))
    }
  }
}
