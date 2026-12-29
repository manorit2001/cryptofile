import AuthenticationServices
import CoreNFC
import Flutter
import UIKit
import UniformTypeIdentifiers

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let documents = DocumentPicker()
  private var passkeys: PasskeyAdapter?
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
    FlutterMethodChannel(
      name: "cryptofile/documents", binaryMessenger: engineBridge.applicationRegistrar.messenger()
    ).setMethodCallHandler(documents.handle)
    passkeys = PasskeyAdapter(messenger: engineBridge.applicationRegistrar.messenger())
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


// Core NFC and UIKit state is confined to the main queue; the C ABI blocks only workers.
private final class NFCBridge: NSObject, NFCTagReaderSessionDelegate {
  static let shared = NFCBridge()
  private var session: NFCTagReaderSession?
  private var tag: NFCISO7816Tag?
  private var alert: UIAlertController?
  private var pending: (([UInt8]?) -> Void)?
  private var pendingID: UUID?
  private var lastOperationID: UUID?
  private var connecting = false
  private var generation = UUID()

  func finish(_ bytes: [UInt8]?) {
    let callback = pending
    pending = nil
    pendingID = nil
    callback?(bytes)
  }

  func close() {
    generation = UUID()
    lastOperationID = nil
    alert?.dismiss(animated: true)
    alert = nil
    let oldSession = session
    session = nil
    tag = nil
    connecting = false
    finish(nil)
    oldSession?.invalidate()
  }

  func cancelPending(_ id: UUID) {
    if pendingID == id || (lastOperationID == id && pendingID == nil) { close() }
  }

  func open(id: UUID, prompt: String, completion: @escaping ([UInt8]?) -> Void) {
    guard pending == nil, session == nil, alert == nil,
      NFCTagReaderSession.readingAvailable,
      let window = UIApplication.shared.connectedScenes
        .compactMap({ $0 as? UIWindowScene })
        .first(where: { $0.activationState == .foregroundActive })?.keyWindow,
      var presenter = window.rootViewController else {
      completion(nil)
      return
    }
    while let presented = presenter.presentedViewController { presenter = presented }
    generation = id
    pendingID = id
    lastOperationID = id
    pending = completion
    let dialog = UIAlertController(title: prompt, message: nil, preferredStyle: .alert)
    dialog.addTextField { field in
      field.isSecureTextEntry = true
      field.autocorrectionType = .no
      field.autocapitalizationType = .none
    }
    dialog.addAction(UIAlertAction(title: "Cancel", style: .cancel) { [weak self] _ in
      guard let self = self, self.generation == id else { return }
      self.close()
    })
    dialog.addAction(UIAlertAction(title: "Continue", style: .default) { [weak self, weak dialog] _ in
      guard let self = self, self.generation == id else { return }
      self.alert = nil
      guard let pin = dialog?.textFields?.first?.text,
        (4...63).contains(pin.utf8.count),
        let reader = NFCTagReaderSession(pollingOption: .iso14443, delegate: self, queue: .main)
      else { self.close(); return }
      let pinBytes = Array(pin.utf8)
      dialog?.textFields?.first?.text = nil
      self.session = reader
      // Keep the PIN only until this session connects or is cancelled.
      let callback = self.pending
      self.pending = { result in callback?(result == nil ? nil : pinBytes) }
      reader.alertMessage = "Hold your security key near the top of your iPhone."
      reader.begin()
    })
    alert = dialog
    presenter.present(dialog, animated: true)
  }

  func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

  func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
    guard self.session === session else { return }
    close()
  }

  func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
    guard self.session === session, tag == nil, !connecting else { return }
    guard tags.count == 1, case let .iso7816(found) = tags[0] else {
      close()
      return
    }
    connecting = true
    let id = generation
    session.connect(to: tags[0]) { [weak self, weak session] error in
      DispatchQueue.main.async {
        guard let self = self, let session = session,
          self.session === session, self.generation == id else { return }
        guard error == nil else { self.close(); return }
        self.connecting = false
        self.tag = found
        self.finish([])
      }
    }
  }

  func exchange(id: UUID, _ input: [UInt8], capacity: Int, completion: @escaping ([UInt8]?) -> Void) {
    guard pending == nil, let tag = tag, session != nil,
      let apdu = NFCISO7816APDU(data: Data(input)) else { completion(nil); return }
    pending = completion
    pendingID = id
    lastOperationID = id
    let sessionID = generation
    tag.sendCommand(apdu: apdu) { [weak self] data, sw1, sw2, error in
      DispatchQueue.main.async {
        guard let self = self, self.generation == sessionID, self.pendingID == id else { return }
        guard error == nil, data.count + 2 <= capacity else { self.close(); return }
        self.finish(Array(data) + [sw1, sw2])
      }
    }
  }
}

// The lock prevents a late callback from writing into an expired caller buffer.
private func nfcWait(_ start: @escaping (UUID, @escaping ([UInt8]?) -> Void) -> Void) -> [UInt8]? {
  guard !Thread.isMainThread else { return nil }
  let semaphore = DispatchSemaphore(value: 0)
  let lock = NSLock()
  var completed = false
  var result: [UInt8]?
  let complete: ([UInt8]?) -> Void = { value in
    lock.lock()
    guard !completed else { lock.unlock(); return }
    completed = true
    result = value
    lock.unlock()
    semaphore.signal()
  }
  let id = UUID()
  DispatchQueue.main.async {
    lock.lock()
    let expired = completed
    lock.unlock()
    if !expired { start(id, complete) }
  }
  if semaphore.wait(timeout: .now() + 120) == .timedOut {
    lock.lock()
    if !completed {
      completed = true
      lock.unlock()
      DispatchQueue.main.async { NFCBridge.shared.cancelPending(id) }
      return nil
    }
    lock.unlock()
  }
  lock.lock()
  let value = result
  lock.unlock()
  return value
}

@_cdecl("vault_nfc_available")
func vault_nfc_available() -> Int32 {
  return NFCTagReaderSession.readingAvailable ? 1 : 0
}

@_cdecl("vault_nfc_open")
func vault_nfc_open(_ prompt: UnsafePointer<CChar>, _ out: UnsafeMutablePointer<UInt8>) -> Int32 {
  let text = String(cString: prompt)
  guard let pin = nfcWait({ id, completion in NFCBridge.shared.open(id: id, prompt: text, completion: completion) }) else { return -1 }
  pin.withUnsafeBufferPointer { buffer in
    if let base = buffer.baseAddress { out.update(from: base, count: buffer.count) }
  }
  return Int32(pin.count)
}

@_cdecl("vault_nfc_exchange")
func vault_nfc_exchange(_ input: UnsafePointer<UInt8>, _ len: Int32,
                        _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int32) -> Int32 {
  guard len > 0, len <= 65544, capacity >= 2 else { return -1 }
  let bytes = Array(UnsafeBufferPointer(start: input, count: Int(len)))
  guard let response = nfcWait({ id, completion in NFCBridge.shared.exchange(id: id, bytes, capacity: Int(capacity), completion: completion) })
  else { return -1 }
  response.withUnsafeBufferPointer { buffer in
    if let base = buffer.baseAddress { out.update(from: base, count: buffer.count) }
  }
  return Int32(response.count)
}

@_cdecl("vault_nfc_close")
func vault_nfc_close() {
  if Thread.isMainThread { NFCBridge.shared.close() }
  else { DispatchQueue.main.async { NFCBridge.shared.close() } }
}

private final class DocumentPicker: NSObject, UIDocumentPickerDelegate {
  private let limit = 4 * 1024 * 1024
  private var pending: FlutterResult?
  private var picker: UIDocumentPickerViewController?
  private var saving = false
  private var folder: URL?
  private var transfer: UUID?
  private let failure = FlutterError(code: "document_failed", message: "Document unavailable", details: nil)

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if call.method == "cancelDestination" {
      folder = nil
      transfer = nil
      picker?.dismiss(animated: true)
      finish(saving ? false : nil)
      result(nil)
      return
    }
    guard pending == nil else { result(failure); return }
    let destination = folder
    folder = nil
    switch call.method {
    case "openDocument", "chooseDestination":
      guard let presenter = UIApplication.shared.connectedScenes
        .compactMap({ $0 as? UIWindowScene })
        .first(where: { $0.activationState == .foregroundActive })?.keyWindow?.rootViewController,
        presenter.presentedViewController == nil, presenter.view.window != nil
      else { result(failure); return }
      saving = call.method == "chooseDestination"
      let controller = UIDocumentPickerViewController(
        forOpeningContentTypes: saving ? [.folder] : [.data], asCopy: false)
      controller.delegate = self
      controller.modalPresentationStyle = .fullScreen
      picker = controller
      pending = result
      presenter.present(controller, animated: true)
    case "writeDestination":
      guard let destination, let args = call.arguments as? [String: Any],
        let name = args["name"] as? String, !name.isEmpty, name != ".", name != "..",
        !name.contains("/"), !name.utf8.contains(0),
        let bytes = args["bytes"] as? FlutterStandardTypedData, bytes.data.count <= limit
      else { result(failure); return }
      pending = result
      coordinate(destination, writing: true) { directory in
        guard try directory.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true else {
          throw CocoaError(.fileWriteUnknown)
        }
        try bytes.data.write(to: directory.appendingPathComponent(name), options: .withoutOverwriting)
        return nil
      }
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func finish(_ value: Any?) {
    let result = pending
    pending = nil
    picker = nil
    transfer = nil
    result?(value)
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    guard controller === picker else { return }
    finish(saving ? false : nil)
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    guard controller === picker else { return }
    guard urls.count == 1, let url = urls.first, url.isFileURL else { finish(failure); return }
    if saving {
      folder = url
      finish(true)
      return
    }
    picker = nil
    coordinate(url, writing: false) { [limit] file in
      guard try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
        throw CocoaError(.fileReadUnknown)
      }
      let handle = try FileHandle(forReadingFrom: file)
      defer { try? handle.close() }
      var data = Data()
      while let chunk = try handle.read(upToCount: limit + 1 - data.count), !chunk.isEmpty {
        data.append(chunk)
        guard data.count <= limit else { throw CocoaError(.fileReadTooLarge) }
      }
      return ["name": url.lastPathComponent, "bytes": FlutterStandardTypedData(bytes: data)]
    }
  }

  private func coordinate(_ url: URL, writing: Bool, operation: @escaping (URL) throws -> Any?) {
    let id = UUID()
    transfer = id
    DispatchQueue.global(qos: .userInitiated).async { [self] in
      let outcome = Result<Any?, Error> {
        guard url.startAccessingSecurityScopedResource() else { throw CocoaError(.fileReadNoPermission) }
        defer { url.stopAccessingSecurityScopedResource() }
        var error: NSError?
        var response: Result<Any?, Error>?
        let access: (URL) -> Void = { coordinated in
          guard DispatchQueue.main.sync(execute: { self.transfer == id }) else { return }
          response = Result { try operation(coordinated) }
        }
        let coordinator = NSFileCoordinator()
        if writing {
          coordinator.coordinate(writingItemAt: url, options: [], error: &error, byAccessor: access)
        } else {
          coordinator.coordinate(readingItemAt: url, options: [], error: &error, byAccessor: access)
        }
        guard error == nil, let response else { throw CocoaError(.fileReadUnknown) }
        return try response.get()
      }
      DispatchQueue.main.async { [self] in
        guard transfer == id else { return }
        switch outcome {
        case .success(let value): finish(value)
        case .failure: finish(failure)
        }
      }
    }
  }
}
