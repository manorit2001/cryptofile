// Compile against the installed Windows SDK; all WebAuthn calls are fakes.
#include "../src/windows.cpp"
#include <cstdlib>
#include <cwchar>
#include <cstdio>
#include <initializer_list>

#define CHECK(condition) do { if (!(condition)) { \
  std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); std::abort(); \
} } while (false)

static DWORD api_version = 6;
static DWORD WINAPI version() { return api_version; }
static WEBAUTHN_CREDENTIAL_ATTESTATION attestation{};
static WEBAUTHN_ASSERTION assertion{};
static HRESULT result = S_OK;
static bool return_response = true;
static bool passkey = false;
static bool raw_salt = false;
static unsigned creates = 0, gets = 0, frees = 0;
static BYTE auth[37]{}, credential_id[1]{7}, signature[1]{8}, salt[32]{9}, secret[32]{};
static WEBAUTHN_HMAC_SECRET_SALT hmac{32, secret, 0, nullptr};

static HRESULT WINAPI create(HWND, PCWEBAUTHN_RP_ENTITY_INFORMATION,
    PCWEBAUTHN_USER_ENTITY_INFORMATION, PCWEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    PCWEBAUTHN_CLIENT_DATA, PCWEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS opt,
    PWEBAUTHN_CREDENTIAL_ATTESTATION* out) {
  ++creates;
  CHECK(opt->dwVersion == WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6);
  CHECK(opt->bEnablePrf == TRUE);
  CHECK(opt->Extensions.cExtensions == 1);
  auto& extension = opt->Extensions.pExtensions[0];
  CHECK(std::wcscmp(extension.pwszExtensionIdentifier,
                    WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET) == 0);
  CHECK(extension.cbExtension == sizeof(BOOL));
  CHECK(extension.pvExtension && *static_cast<BOOL*>(extension.pvExtension) == TRUE);
  CHECK(opt->dwUserVerificationRequirement == WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED);
  CHECK(opt->dwAuthenticatorAttachment == (passkey ? WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY
      : WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM));
  CHECK(opt->bRequireResidentKey == passkey);
  CHECK(opt->pExcludeCredentialList == nullptr);
  *out = return_response ? &attestation : nullptr;
  return result;
}

static HRESULT WINAPI get(HWND, LPCWSTR, PCWEBAUTHN_CLIENT_DATA,
    PCWEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS opt, PWEBAUTHN_ASSERTION* out) {
  ++gets;
  CHECK(opt->dwVersion == WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6);
  CHECK(opt->dwFlags == (raw_salt ? WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG : 0));
  CHECK(opt->dwUserVerificationRequirement == WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED);
  CHECK(opt->dwAuthenticatorAttachment == (passkey ? WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY
      : WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM));
  CHECK(opt->Extensions.cExtensions == 0); // SDK takes assertion salts separately.
  CHECK(opt->pAllowCredentialList && opt->pAllowCredentialList->cCredentials == 1);
  auto credential = opt->pAllowCredentialList->ppCredentials[0];
  CHECK(credential->cbId == 1 && credential->pbId == credential_id);
  CHECK(credential->dwTransports == (passkey ? 0 : WEBAUTHN_CTAP_TRANSPORT_USB));
  auto values = opt->pHmacSecretSaltValues;
  CHECK(values && values->cCredWithHmacSecretSaltList == 0);
  CHECK(values->pCredWithHmacSecretSaltList == nullptr);
  CHECK(values->pGlobalHmacSalt && values->pGlobalHmacSalt->cbFirst == 32);
  CHECK(values->pGlobalHmacSalt->pbFirst == salt); // No bridge-side transform.
  CHECK(values->pGlobalHmacSalt->cbSecond == 0);
  CHECK(values->pGlobalHmacSalt->pbSecond == nullptr);
  *out = return_response ? &assertion : nullptr;
  return result;
}
static void WINAPI free_attestation(PWEBAUTHN_CREDENTIAL_ATTESTATION a) {
  CHECK(a == &attestation); ++frees;
}
static void WINAPI free_assertion(PWEBAUTHN_ASSERTION a) {
  CHECK(a == &assertion); ++frees;
}
static void reset() {
  result = S_OK;
  return_response = true;
  attestation = {};
  attestation.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5;
  attestation.bPrfEnabled = TRUE;
  attestation.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
  attestation.cbAuthenticatorData = sizeof(auth);
  attestation.pbAuthenticatorData = auth;
  attestation.cbCredentialId = sizeof(credential_id);
  attestation.pbCredentialId = credential_id;
  assertion = {};
  assertion.dwVersion = WEBAUTHN_ASSERTION_VERSION_4;
  assertion.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
  assertion.cbAuthenticatorData = sizeof(auth);
  assertion.pbAuthenticatorData = auth;
  assertion.Credential.cbId = sizeof(credential_id);
  assertion.Credential.pbId = credential_id;
  assertion.cbSignature = sizeof(signature);
  assertion.pbSignature = signature;
  hmac = {32, secret, 0, nullptr};
  assertion.pHmacSecret = &hmac;
  std::memset(secret, 0x5a, sizeof(secret));
}

int main() {
  // Do not load webauthn.dll, find a window, prompt, or access an authenticator.
  WebAuthn api{nullptr};
  api.version = version;
  api.create = create;
  api.get = get;
  api.free_attestation = free_attestation;
  api.free_assertion = free_assertion;
  for (DWORD v : {5UL, 6UL, 9UL}) {
    api_version = v;
    CHECK(api.supported() == (v >= 6));
  }
  api.get = nullptr;
  CHECK(!api.supported());
  api.get = get;
  Response out{};
  BYTE user[32]{}, json[2]{'{', '}'};
  auto registration = [&]() {
    auto calls = creates, released = frees;
    auto status = webauthn(api, nullptr, L"vault.example", json, sizeof(json),
        credential_id, 0, salt, user, FALSE, passkey, raw_salt, &out);
    CHECK(creates == calls + 1); // No retry after an unsupported response.
    CHECK(frees == released + (return_response ? 1 : 0));
    return status;
  };
  auto evaluate = [&]() {
    auto calls = gets, released = frees;
    auto status = webauthn(api, nullptr, L"vault.example", json, sizeof(json),
        credential_id, sizeof(credential_id), salt, nullptr, FALSE, passkey, raw_salt, &out);
    CHECK(gets == calls + 1);
    CHECK(frees == released + (return_response ? 1 : 0));
    return status;
  };
  for (bool platform : {false, true}) {
    passkey = platform;
    reset();
    CHECK(registration() == ERROR_SUCCESS);
    CHECK(out.auth_len == sizeof(auth) && out.id_len == sizeof(credential_id));
    attestation.bPrfEnabled = FALSE;
    CHECK(registration() == ERROR_NOT_SUPPORTED); // No non-PRF fallback.
    reset(); attestation.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4;
    CHECK(registration() == ERROR_NOT_SUPPORTED);
    reset(); attestation.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
    CHECK(registration() == (passkey ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED));
    reset(); attestation.cbAuthenticatorData = sizeof(out.auth) + 1;
    CHECK(registration() == ERROR_INVALID_DATA);
    reset(); return_response = false;
    CHECK(registration() == ERROR_INVALID_DATA);
    reset(); result = NTE_USER_CANCELLED;
    CHECK(registration() == ERROR_CANCELLED);
    for (bool raw : {false, true}) {
      raw_salt = raw;
      reset();
      CHECK(evaluate() == ERROR_SUCCESS);
      for (auto byte : out.prf) CHECK(byte == 0x5a);
      for (auto byte : secret) CHECK(byte == 0);
      reset(); assertion.pHmacSecret = nullptr;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); hmac.pbFirst = nullptr;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); hmac.cbFirst = 31;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); assertion.dwVersion = WEBAUTHN_ASSERTION_VERSION_2;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); assertion.dwVersion = WEBAUTHN_ASSERTION_VERSION_3;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); assertion.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
      CHECK(evaluate() == (passkey ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED));
      reset(); return_response = false;
      CHECK(evaluate() == ERROR_INVALID_DATA);
      reset(); result = NTE_NOT_SUPPORTED;
      auto calls = gets;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      CHECK(gets == calls + 1); // Never retry with different salt semantics.
      reset(); result = NTE_USER_CANCELLED;
      CHECK(evaluate() == ERROR_CANCELLED);
    }
  }
  CHECK(creates > 0 && gets > 0 && frees > 0);
  std::puts("Windows WebAuthn native regression tests passed");
}
