#include <windows.h>
#include <webauthn.h>
#include <cstring>

// Keep SDK structure layouts in the SDK. Never pass an OS allocation to Dart.
struct Response {
  DWORD auth_len, id_len, sig_len;
  BYTE auth[4096], id[1023], sig[80], prf[32];
};

static bool copy_response(Response* out, DWORD size, const BYTE* data,
                          DWORD length, const BYTE* id) {
  if (!data || size < 37 || size > sizeof(out->auth) || !id || !length ||
      length > sizeof(out->id)) return false;
  memcpy(out->auth, data, size);
  memcpy(out->id, id, length);
  out->auth_len = size;
  out->id_len = length;
  return true;
}

// Keep recovery usable even on Windows versions without WebAuthn.
struct WebAuthn {
  HMODULE dll = LoadLibraryExW(L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  ~WebAuthn() { if (dll) FreeLibrary(dll); }

  template <typename T> T load(const char* name) const {
    return dll ? reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(dll, name))) : nullptr;
  }
  decltype(&WebAuthNGetApiVersionNumber) version = load<decltype(version)>("WebAuthNGetApiVersionNumber");
  decltype(&WebAuthNAuthenticatorMakeCredential) create = load<decltype(create)>("WebAuthNAuthenticatorMakeCredential");
  decltype(&WebAuthNFreeCredentialAttestation) free_attestation = load<decltype(free_attestation)>("WebAuthNFreeCredentialAttestation");
  decltype(&WebAuthNAuthenticatorGetAssertion) get = load<decltype(get)>("WebAuthNAuthenticatorGetAssertion");
  decltype(&WebAuthNFreeAssertion) free_assertion = load<decltype(free_assertion)>("WebAuthNFreeAssertion");

  bool supported() const {
    return version && create && free_attestation && get && free_assertion &&
           version() >= WEBAUTHN_API_VERSION_6;
  }
};

static DWORD failure(HRESULT hr) {
  if (hr == NTE_NOT_SUPPORTED || hr == NTE_INVALID_PARAMETER || hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED))
    return ERROR_NOT_SUPPORTED;
  if (hr == NTE_USER_CANCELLED || hr == HRESULT_FROM_WIN32(ERROR_CANCELLED))
    return ERROR_CANCELLED;
  return ERROR_INVALID_DATA;
}

extern "C" DWORD vault_webauthn(const wchar_t* rp, BYTE* json, DWORD json_len,
                                BYTE* id, DWORD id_len, BYTE* salt, BYTE* user,
                                BOOL reconnect, Response* out) {
  WebAuthn api;
  if (!api.supported()) return ERROR_NOT_SUPPORTED;
  HWND owner = GetForegroundWindow();
  DWORD pid = 0;
  if (!owner || !GetWindowThreadProcessId(owner, &pid) || pid != GetCurrentProcessId())
    return ERROR_CANCELLED;
  WEBAUTHN_CLIENT_DATA client{1, json_len, json, WEBAUTHN_HASH_ALGORITHM_SHA_256};
  WEBAUTHN_CREDENTIAL_EX credential{1, id_len, id, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                                    WEBAUTHN_CTAP_TRANSPORT_USB};
  auto entry = &credential;
  WEBAUTHN_CREDENTIAL_LIST list{1, &entry};
  const DWORD external = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
  const DWORD required = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
  DWORD status = ERROR_INVALID_DATA;
  if (user) {
    if (MessageBoxW(owner, id_len ? L"Remove the backup key. Insert a different primary USB key."
                                  : L"Insert the backup USB key first. Registration will be followed by verification.",
                    L"Cryptofile security key", MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
      return ERROR_CANCELLED;
    WEBAUTHN_RP_ENTITY_INFORMATION site{1, rp, L"Cryptofile", nullptr};
    WEBAUTHN_USER_ENTITY_INFORMATION person{1, 32, user, L"Cryptofile", nullptr, L"Vault administrator"};
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER es256{1, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, -7};
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS params{1, &es256};
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS opt{};
    opt.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6;
    opt.dwTimeoutMilliseconds = 60000;
    opt.dwAuthenticatorAttachment = external;
    opt.dwUserVerificationRequirement = required;
    opt.bEnablePrf = TRUE;
    if (id_len) opt.pExcludeCredentialList = &list;
    PWEBAUTHN_CREDENTIAL_ATTESTATION a = nullptr;
    HRESULT hr = api.create(owner, &site, &person, &params, &client, &opt, &a);
    if (SUCCEEDED(hr) && a) {
      if (a->dwVersion < WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5 ||
          !a->bPrfEnabled || a->dwUsedTransport != WEBAUTHN_CTAP_TRANSPORT_USB)
        status = ERROR_NOT_SUPPORTED;
      else if (copy_response(out,a->cbAuthenticatorData,a->pbAuthenticatorData,a->cbCredentialId,a->pbCredentialId))
        status = ERROR_SUCCESS;
    }
    if (a) api.free_attestation(a);
    return FAILED(hr) ? failure(hr) : status;
  }
  if (reconnect && MessageBoxW(owner, L"Unplug and reconnect the same USB key, then click OK to verify it again.",
                               L"Cryptofile security key", MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
    return ERROR_CANCELLED;
  WEBAUTHN_HMAC_SECRET_SALT first{32, salt, 0, nullptr};
  WEBAUTHN_HMAC_SECRET_SALT_VALUES values{&first, 0, nullptr};
  WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS opt{};
  opt.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6;
  opt.dwTimeoutMilliseconds = 60000;
  opt.dwAuthenticatorAttachment = external;
  opt.dwUserVerificationRequirement = required;
  opt.pAllowCredentialList = &list;
  // dwFlags stays zero: the SDK applies the WebAuthn PRF input transform.
  opt.pHmacSecretSaltValues = &values;
  PWEBAUTHN_ASSERTION a = nullptr;
  HRESULT hr = api.get(owner, rp, &client, &opt, &a);
  if (SUCCEEDED(hr) && a) {
    auto result = a->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 ? a->pHmacSecret : nullptr;
    if (!result || !result->pbFirst || result->cbFirst != 32 ||
        a->dwVersion < WEBAUTHN_ASSERTION_VERSION_4 ||
        a->dwUsedTransport != WEBAUTHN_CTAP_TRANSPORT_USB) status = ERROR_NOT_SUPPORTED;
    else if (a->pbSignature && a->cbSignature && a->cbSignature <= sizeof(out->sig) &&
             copy_response(out,a->cbAuthenticatorData,a->pbAuthenticatorData,a->Credential.cbId,a->Credential.pbId)) {
      memcpy(out->sig,a->pbSignature,a->cbSignature);
      out->sig_len = a->cbSignature;
      memcpy(out->prf,result->pbFirst,32);
      status = ERROR_SUCCESS;
    }
    if (result && result->pbFirst && result->cbFirst == 32) SecureZeroMemory(result->pbFirst,32);
  }
  if (a) api.free_assertion(a);
  return FAILED(hr) ? failure(hr) : status;
}

#ifdef CRYPTOFILE_CTAP2
#include <wincred.h>
// Keep the PIN out of Flutter state, the command line and credential storage.
extern "C" int vault_ctap_pin(const wchar_t* prompt, unsigned char* out) {
  HWND owner = GetForegroundWindow();
  DWORD pid = 0;
  if (!owner || !GetWindowThreadProcessId(owner, &pid) || pid != GetCurrentProcessId())
    return 0;
  CREDUI_INFOW info = {};
  info.cbSize = sizeof(info);
  info.hwndParent = owner;
  info.pszCaptionText = L"Cryptofile security key";
  info.pszMessageText = prompt;
  wchar_t user[CREDUI_MAX_USERNAME_LENGTH + 1] = L"Security key";
  wchar_t pin[65] = {};
  BOOL save = FALSE;
  DWORD result = CredUIPromptForCredentialsW(&info, L"Cryptofile USB key", nullptr,
      0, user, ARRAYSIZE(user), pin, ARRAYSIZE(pin), &save,
      CREDUI_FLAGS_GENERIC_CREDENTIALS | CREDUI_FLAGS_ALWAYS_SHOW_UI |
      CREDUI_FLAGS_DO_NOT_PERSIST | CREDUI_FLAGS_KEEP_USERNAME);
  int n = 0;
  if (result == NO_ERROR)
    n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, pin, -1,
                            reinterpret_cast<char*>(out), 64, nullptr, nullptr);
  SecureZeroMemory(pin, sizeof(pin));
  SecureZeroMemory(user, sizeof(user));
  return n > 0 ? n - 1 : 0;
}
#endif
