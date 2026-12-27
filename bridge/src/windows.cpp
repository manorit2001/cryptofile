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

extern "C" BOOL vault_webauthn_available() {
  return WebAuthn().supported();
}

static DWORD failure(HRESULT hr) {
  if (hr == NTE_NOT_SUPPORTED || hr == NTE_INVALID_PARAMETER || hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED))
    return ERROR_NOT_SUPPORTED;
  if (hr == NTE_USER_CANCELLED || hr == HRESULT_FROM_WIN32(ERROR_CANCELLED))
    return ERROR_CANCELLED;
  return ERROR_INVALID_DATA;
}

static DWORD webauthn(const WebAuthn& api, HWND owner, const wchar_t* rp,
                      BYTE* json, DWORD json_len, BYTE* id, DWORD id_len,
                      BYTE* salt, BYTE* user, BOOL backup, BOOL passkey,
                      BOOL raw_salt, Response* out) {
  WEBAUTHN_CLIENT_DATA client{1, json_len, json, WEBAUTHN_HASH_ALGORITHM_SHA_256};
  WEBAUTHN_CREDENTIAL_EX credential{1, id_len, id, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                                    passkey ? 0UL : WEBAUTHN_CTAP_TRANSPORT_USB};
  auto entry = &credential;
  WEBAUTHN_CREDENTIAL_LIST list{1, &entry};
  const DWORD attachment = passkey ? WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY
                                   : WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
  const DWORD required = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
  DWORD status = ERROR_INVALID_DATA;
  if (user) {
    if (!passkey && id_len &&
        MessageBoxW(owner, L"Switch to a different USB security key for registration.",
                    L"Cryptofile security key", MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
      return ERROR_CANCELLED;
    WEBAUTHN_RP_ENTITY_INFORMATION site{1, rp, L"Cryptofile", nullptr};
    const wchar_t* name = backup ? L"Cryptofile backup" : L"Cryptofile primary";
    WEBAUTHN_USER_ENTITY_INFORMATION person{1, 32, user, name, nullptr, name};
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER es256{1, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, -7};
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS params{1, &es256};
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS opt{};
    opt.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6;
    opt.dwTimeoutMilliseconds = 60000;
    opt.dwAuthenticatorAttachment = attachment;
    opt.dwUserVerificationRequirement = required;
    // Request CTAP hmac-secret explicitly as well as enabling the PRF API.
    BOOL hmac_secret = TRUE;
    WEBAUTHN_EXTENSION extension{WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
                                 sizeof(hmac_secret), &hmac_secret};
    opt.Extensions = WEBAUTHN_EXTENSIONS{1, &extension};
    opt.bEnablePrf = TRUE;
    opt.bRequireResidentKey = passkey;
    if (id_len) opt.pExcludeCredentialList = &list;
    PWEBAUTHN_CREDENTIAL_ATTESTATION a = nullptr;
    HRESULT hr = api.create(owner, &site, &person, &params, &client, &opt, &a);
    if (SUCCEEDED(hr) && a) {
      if (a->dwVersion < WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5 ||
          !a->bPrfEnabled || (!passkey && a->dwUsedTransport != WEBAUTHN_CTAP_TRANSPORT_USB))
        status = ERROR_NOT_SUPPORTED;
      else if (copy_response(out,a->cbAuthenticatorData,a->pbAuthenticatorData,a->cbCredentialId,a->pbCredentialId))
        status = ERROR_SUCCESS;
    }
    if (a) api.free_attestation(a);
    return FAILED(hr) ? failure(hr) : status;
  }
  WEBAUTHN_HMAC_SECRET_SALT first{32, salt, 0, nullptr};
  WEBAUTHN_HMAC_SECRET_SALT_VALUES values{&first, 0, nullptr};
  WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS opt{};
  opt.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6;
  opt.dwTimeoutMilliseconds = 60000;
  opt.dwAuthenticatorAttachment = attachment;
  opt.dwUserVerificationRequirement = required;
  opt.pAllowCredentialList = &list;
  // Passkeys and legacy WebAuthn slots use the SDK's PRF salt transform.
  if (raw_salt) opt.dwFlags = WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG;
  opt.pHmacSecretSaltValues = &values;
  PWEBAUTHN_ASSERTION a = nullptr;
  HRESULT hr = api.get(owner, rp, &client, &opt, &a);
  if (SUCCEEDED(hr) && a) {
    auto result = a->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 ? a->pHmacSecret : nullptr;
    if (!result || !result->pbFirst || result->cbFirst != 32 ||
        a->dwVersion < WEBAUTHN_ASSERTION_VERSION_4 ||
        (!passkey && a->dwUsedTransport != WEBAUTHN_CTAP_TRANSPORT_USB)) status = ERROR_NOT_SUPPORTED;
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

extern "C" DWORD vault_webauthn(const wchar_t* rp, BYTE* json, DWORD json_len,
                                BYTE* id, DWORD id_len, BYTE* salt, BYTE* user,
                                BOOL backup, BOOL passkey, BOOL raw_salt, Response* out) {
  WebAuthn api;
  if (!api.supported()) return ERROR_NOT_SUPPORTED;
  HWND owner = GetForegroundWindow();
  DWORD pid = 0;
  if (!owner || !GetWindowThreadProcessId(owner, &pid) || pid != GetCurrentProcessId())
    return ERROR_CANCELLED;
  return webauthn(api, owner, rp, json, json_len, id, id_len, salt, user,
                  backup, passkey, raw_salt, out);
}
