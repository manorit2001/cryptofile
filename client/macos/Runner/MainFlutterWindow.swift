import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private var passkeys: PasskeyAdapter?
  private var activeVault: URL?
  private let bookmarkKey = "recentVaultBookmarks"

  private func handlePicker(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "choose", "open", "save":
      let panel: NSSavePanel
      if call.method == "save" {
        panel = NSSavePanel()
      } else {
        let open = NSOpenPanel()
        open.canChooseDirectories = call.method == "choose"
        open.canChooseFiles = !open.canChooseDirectories
        panel = open
      }
      panel.beginSheetModal(for: self) { response in
        result(response == .OK ? panel.url?.path : nil)
      }
    case "syncBookmarks":
      guard let paths = call.arguments as? [String] else {
        result(FlutterMethodNotImplemented)
        return
      }
      let defaults = UserDefaults.standard
      var bookmarks = defaults.dictionary(forKey: bookmarkKey) as? [String: Data] ?? [:]
      bookmarks = bookmarks.filter { paths.contains($0.key) }
      // Bookmark the vault itself, even when creation granted access to its parent.
      for path in paths where bookmarks[path] == nil {
        bookmarks[path] = try? URL(fileURLWithPath: path, isDirectory: true)
          .bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil,
                        relativeTo: nil)
      }
      defaults.set(bookmarks, forKey: bookmarkKey)
      result(nil)
    case "restoreBookmark":
      if let path = call.arguments as? String, activeVault?.path == path {
        result(nil)
        return
      }
      activeVault?.stopAccessingSecurityScopedResource()
      activeVault = nil
      var stale = false
      if let path = call.arguments as? String,
         let data = UserDefaults.standard.dictionary(forKey: bookmarkKey)?[path] as? Data,
         let url = try? URL(resolvingBookmarkData: data,
                            options: [.withSecurityScope, .withoutUI, .withoutMounting],
                            relativeTo: nil, bookmarkDataIsStale: &stale),
         url.path == path, url.startAccessingSecurityScopedResource() {
        activeVault = url
        if stale, let renewed = try? url.bookmarkData(options: .withSecurityScope,
            includingResourceValuesForKeys: nil, relativeTo: nil) {
          var bookmarks = UserDefaults.standard.dictionary(forKey: bookmarkKey) ?? [:]
          bookmarks[path] = renewed
          UserDefaults.standard.set(bookmarks, forKey: bookmarkKey)
        }
      }
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    passkeys = PasskeyAdapter(messenger: flutterViewController.engine.binaryMessenger)

    let folders = FlutterMethodChannel(name: "cryptofile/folders",
                                       binaryMessenger: flutterViewController.engine.binaryMessenger)
    folders.setMethodCallHandler { [weak self] call, result in
      self?.handlePicker(call, result: result)
    }
    super.awakeFromNib()
  }
}
