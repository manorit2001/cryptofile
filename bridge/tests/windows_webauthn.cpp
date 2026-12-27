// Compile against the installed Windows SDK; all WebAuthn calls are fakes.
#include "../src/windows.cpp"
#include <cstdlib>
#include <cwchar>
#include <cstdio>
#include <initializer_list>
#include <vector>

#define CHECK(condition) do { if (!(condition)) { \
  std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); std::abort(); \
} } while (false)

static_assert(static_cast<DWORD>(WebAuthnStage::Owner) == 4, "Rust stage mapping");
static_assert(static_cast<DWORD>(WebAuthnEvent::AuthenticatorFlags) == 31, "Rust event mapping");
struct Diagnostic { DWORD stage, outcome; long long code; };
static std::vector<Diagnostic> diagnostics;
extern "C" void vault_webauthn_diagnostic(DWORD stage, DWORD outcome, long long code) {
  diagnostics.push_back({stage, outcome, code});
}
static void logged(WebAuthnStage stage, WebAuthnEvent outcome, long long code = 0) {
  for (const auto& event : diagnostics) {
    if (event.stage == static_cast<DWORD>(stage) &&
        event.outcome == static_cast<DWORD>(outcome) && event.code == code) return;
  }
  CHECK(false);
}
static void response_logged(WebAuthnStage stage, HRESULT result, DWORD status) {
  logged(stage, WebAuthnEvent::Hresult, result);
  logged(stage, WebAuthnEvent::MappedStatus, status);
  size_t hresult_index = diagnostics.size(), status_index = diagnostics.size();
  for (size_t i = 0; i < diagnostics.size(); ++i) {
    if (diagnostics[i].outcome == static_cast<DWORD>(WebAuthnEvent::Hresult)) hresult_index = i;
    if (diagnostics[i].outcome == static_cast<DWORD>(WebAuthnEvent::MappedStatus)) status_index = i;
  }
  CHECK(hresult_index < status_index); // Preserve the original error before mapping.
}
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
  diagnostics.clear();
  result = S_OK;
  return_response = true;
  auth[32] = 0x45;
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
    diagnostics.clear();
    CHECK(api.supported() == (v >= 6));
    logged(WebAuthnStage::Availability, WebAuthnEvent::ApiVersion, v);
    logged(WebAuthnStage::Availability, v >= 6 ? WebAuthnEvent::Supported : WebAuthnEvent::UnsupportedApiVersion);
  }
  api.get = nullptr;
  CHECK(!api.supported());
  logged(WebAuthnStage::Availability, WebAuthnEvent::MissingEntryPoints);
  api.get = get;
  Response out{};
  BYTE user[32]{}, json[2]{'{', '}'};
  auto registration = [&]() {
    auto calls = creates, released = frees;
    auto status = webauthn(api, nullptr, L"vault.example", json, sizeof(json),
        credential_id, 0, salt, user, FALSE, passkey, raw_salt, &out);
    response_logged(WebAuthnStage::Registration, result, status);
    logged(WebAuthnStage::Registration, WebAuthnEvent::RequestedPrf, TRUE);
    logged(WebAuthnStage::Registration, WebAuthnEvent::RequestedHmacSecret, TRUE);
    logged(WebAuthnStage::Registration, WebAuthnEvent::RequestedResidentKey, passkey);
    logged(WebAuthnStage::Registration, WebAuthnEvent::OptionsVersion, 6);
    logged(WebAuthnStage::Registration, WebAuthnEvent::RequestedAttachment, passkey ?
        WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY : WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM);
    logged(WebAuthnStage::Registration, WebAuthnEvent::RequestedVerification, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED);
    logged(WebAuthnStage::Registration, WebAuthnEvent::ResponseReturned, return_response);
    if (SUCCEEDED(result) && return_response) {
      logged(WebAuthnStage::Registration, WebAuthnEvent::ResponseVersion, attestation.dwVersion);
      logged(WebAuthnStage::Registration, WebAuthnEvent::AuthenticatorFlags, auth[32]);
      if (attestation.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_5)
        logged(WebAuthnStage::Registration, WebAuthnEvent::PrfEnabled, attestation.bPrfEnabled);
      if (attestation.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4)
        logged(WebAuthnStage::Registration, WebAuthnEvent::UsedTransport, attestation.dwUsedTransport);
    }
    CHECK(creates == calls + 1); // No retry after an unsupported response.
    CHECK(frees == released + (return_response ? 1 : 0));
    return status;
  };
  auto evaluate = [&]() {
    auto calls = gets, released = frees;
    auto status = webauthn(api, nullptr, L"vault.example", json, sizeof(json),
        credential_id, sizeof(credential_id), salt, nullptr, FALSE, passkey, raw_salt, &out);
    response_logged(WebAuthnStage::Assertion, result, status);
    logged(WebAuthnStage::Assertion, WebAuthnEvent::OptionsVersion, 6);
    logged(WebAuthnStage::Assertion, WebAuthnEvent::RawSalt, raw_salt);
    logged(WebAuthnStage::Assertion, WebAuthnEvent::RequestedFlags, raw_salt ? WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG : 0);
    logged(WebAuthnStage::Assertion, WebAuthnEvent::RequestedSalt, TRUE);
    logged(WebAuthnStage::Assertion, WebAuthnEvent::ResponseReturned, return_response);
    if (SUCCEEDED(result) && return_response) {
      logged(WebAuthnStage::Assertion, WebAuthnEvent::ResponseVersion, assertion.dwVersion);
      if (assertion.pbAuthenticatorData)
        logged(WebAuthnStage::Assertion, WebAuthnEvent::AuthenticatorFlags, auth[32]);
      if (assertion.dwVersion >= WEBAUTHN_ASSERTION_VERSION_4)
        logged(WebAuthnStage::Assertion, WebAuthnEvent::UsedTransport, assertion.dwUsedTransport);
    }
    CHECK(gets == calls + 1);
    CHECK(frees == released + (return_response ? 1 : 0));
    return status;
  };
  for (bool platform : {false, true}) {
    passkey = platform;
    reset();
    CHECK(registration() == ERROR_SUCCESS);
    logged(WebAuthnStage::Registration, WebAuthnEvent::Success);
    CHECK(out.auth_len == sizeof(auth) && out.id_len == sizeof(credential_id));
    attestation.bPrfEnabled = FALSE;
    CHECK(registration() == ERROR_NOT_SUPPORTED); // No non-PRF fallback.
    logged(WebAuthnStage::Registration, WebAuthnEvent::MissingPrf);
    logged(WebAuthnStage::Registration, WebAuthnEvent::PrfEnabled, FALSE);
    reset(); attestation.bPrfEnabled = FALSE; auth[32] = 0xc5;
    CHECK(registration() == ERROR_SUCCESS && out.require_hmac_extension == 1);
    reset(); attestation.bPrfEnabled = FALSE; auth[32] = 0xc5;
    attestation.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
    CHECK(registration() == ERROR_NOT_SUPPORTED);
    reset(); attestation.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_4;
    CHECK(registration() == ERROR_NOT_SUPPORTED);
    logged(WebAuthnStage::Registration, WebAuthnEvent::UnsupportedResponseVersion);
    reset(); attestation.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
    CHECK(registration() == (passkey ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED));
    logged(WebAuthnStage::Registration, passkey ? WebAuthnEvent::Success : WebAuthnEvent::RejectedTransport);
    reset(); attestation.cbAuthenticatorData = sizeof(out.auth) + 1;
    CHECK(registration() == ERROR_INVALID_DATA);
    logged(WebAuthnStage::Registration, WebAuthnEvent::InvalidResponse);
    reset(); return_response = false;
    CHECK(registration() == ERROR_INVALID_DATA);
    logged(WebAuthnStage::Registration, WebAuthnEvent::MissingResponse);
    reset(); result = NTE_USER_CANCELLED;
    CHECK(registration() == ERROR_CANCELLED);
    for (bool raw : {false, true}) {
      raw_salt = raw;
      reset();
      CHECK(evaluate() == ERROR_SUCCESS);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::Success);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::PrfEnabled, TRUE);
      for (auto byte : out.prf) CHECK(byte == 0x5a);
      for (auto byte : secret) CHECK(byte == 0);
      reset(); assertion.pHmacSecret = nullptr;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::MissingPrf);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::PrfEnabled, FALSE);
      reset(); hmac.pbFirst = nullptr;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::MissingPrf);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::PrfEnabled, FALSE);
      reset(); hmac.cbFirst = 31;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::InvalidPrf);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::PrfEnabled, FALSE);
      reset(); assertion.dwVersion = WEBAUTHN_ASSERTION_VERSION_2;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); assertion.dwVersion = WEBAUTHN_ASSERTION_VERSION_3;
      CHECK(evaluate() == ERROR_NOT_SUPPORTED);
      reset(); assertion.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
      CHECK(evaluate() == (passkey ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED));
      logged(WebAuthnStage::Assertion, passkey ? WebAuthnEvent::Success : WebAuthnEvent::RejectedTransport);
      reset(); return_response = false;
      CHECK(evaluate() == ERROR_INVALID_DATA);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::MissingResponse);
      reset(); assertion.pbSignature = nullptr;
      CHECK(evaluate() == ERROR_INVALID_DATA);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::InvalidSignature);
      reset(); assertion.pbAuthenticatorData = nullptr;
      CHECK(evaluate() == ERROR_INVALID_DATA);
      logged(WebAuthnStage::Assertion, WebAuthnEvent::InvalidResponse);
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
