#include "flutter_window.h"

#include <dbt.h>
#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>
#include <optional>
#include <shobjidl.h>
#include <wrl/client.h>
#include "utils.h"
#include <wtsapi32.h>

extern "C" {
#include <hidsdi.h>
}

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  if (!WTSRegisterSessionNotification(GetHandle(), NOTIFY_FOR_THIS_SESSION)) {
    return false;
  }
  DEV_BROADCAST_DEVICEINTERFACE filter{};
  filter.dbcc_size = sizeof(filter);
  filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
  HidD_GetHidGuid(&filter.dbcc_classguid);
  hid_notifications_ = RegisterDeviceNotification(
      GetHandle(), &filter, DEVICE_NOTIFY_WINDOW_HANDLE);
  if (!hid_notifications_) {
    WTSUnRegisterSessionNotification(GetHandle());
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  flutter::MethodChannel<flutter::EncodableValue> folders(
      flutter_controller_->engine()->messenger(), "cryptofile/folders",
      &flutter::StandardMethodCodec::GetInstance());
  folders.SetMethodCallHandler([this](const auto& call, auto result) {
    if (call.method_name() != "choose") {
      result->NotImplemented();
      return;
    }
    Microsoft::WRL::ComPtr<IFileOpenDialog> dialog;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_PPV_ARGS(&dialog));
    if (SUCCEEDED(hr)) {
      hr = dialog->SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM |
                              FOS_PATHMUSTEXIST | FOS_DONTADDTORECENT);
    }
    if (SUCCEEDED(hr)) hr = dialog->Show(GetHandle());
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
      result->Success();
      return;
    }
    Microsoft::WRL::ComPtr<IShellItem> folder;
    if (SUCCEEDED(hr)) hr = dialog->GetResult(&folder);
    PWSTR path = nullptr;
    if (SUCCEEDED(hr)) hr = folder->GetDisplayName(SIGDN_FILESYSPATH, &path);
    if (FAILED(hr)) {
      result->Error("folder", "Cannot select this folder");
      return;
    }
    const auto selected = Utf8FromUtf16(path);
    CoTaskMemFree(path);
    result->Success(flutter::EncodableValue(selected));
  });
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
    // A surface created while hidden can stay blank or retain its old size
    // even when the child HWND already matches the visible client area.
    const RECT area = GetClientArea();
    HWND view = flutter_controller_->view()->GetNativeWindow();
    if (area.right > 1 && area.bottom > 0 && !IsIconic(GetHandle())) {
      MoveWindow(view, 0, 0, area.right - 1, area.bottom, FALSE);
      MoveWindow(view, 0, 0, area.right, area.bottom, TRUE);
      flutter_controller_->ForceRedraw();
    }
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Win32Window clears its HWND before calling OnDestroy.
  if (message == WM_DESTROY && hid_notifications_) {
    UnregisterDeviceNotification(hid_notifications_);
    hid_notifications_ = nullptr;
    WTSUnRegisterSessionNotification(hwnd);
  }
  if (message == WM_DEVICECHANGE && wparam == DBT_DEVICEREMOVECOMPLETE &&
      lparam && flutter_controller_) {
    const auto* device =
        reinterpret_cast<const DEV_BROADCAST_DEVICEINTERFACE*>(lparam);
    if (device->dbcc_devicetype == DBT_DEVTYP_DEVICEINTERFACE) {
      // WebAuthn hides the HID path. Dart knows when setup needs a key swap.
      flutter::MethodChannel<> channel(
          flutter_controller_->engine()->messenger(), "cryptofile/lifecycle",
          &flutter::StandardMethodCodec::GetInstance());
      channel.InvokeMethod("deviceRemoved", nullptr);
    }
  }
  if (message == WM_WTSSESSION_CHANGE &&
      (wparam == WTS_SESSION_LOCK || wparam == WTS_REMOTE_DISCONNECT ||
       wparam == WTS_CONSOLE_DISCONNECT)) {
    // Drive the same hidden lifecycle event as a manual minimize.
    ShowWindow(hwnd, SW_MINIMIZE);
    return 0;
  }
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
