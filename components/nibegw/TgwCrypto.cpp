#include "TgwCrypto.h"

#if !defined(NIBEGW_TGW_HOST_TEST) && __has_include(<esp_idf_version.h>)
#include <esp_idf_version.h>
#endif

#if defined(NIBEGW_TGW_HOST_TEST)
// The host tests link their own implementation.
#elif defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 6
// ESP-IDF 6 ships Mbed TLS 4, which no longer declares the legacy mbedtls_md HMAC API
// publicly; ESPHome's own hmac_sha256 component switches to PSA Crypto the same way.
#include "psa/crypto.h"

namespace esphome {
namespace nibegw {
namespace tgw {

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out) {
  if (psa_crypto_init() != PSA_SUCCESS)
    return false;
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
  mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
  if (psa_import_key(&attributes, key, key_len, &key_id) != PSA_SUCCESS)
    return false;
  size_t out_len = 0;
  psa_status_t status =
      psa_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_256), data, len, out, SHA256_LEN, &out_len);
  psa_destroy_key(key_id);
  return status == PSA_SUCCESS && out_len == SHA256_LEN;
}

}  // namespace tgw
}  // namespace nibegw
}  // namespace esphome
#elif __has_include("mbedtls/md.h")
#include "mbedtls/md.h"

namespace esphome {
namespace nibegw {
namespace tgw {

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  return info != nullptr && mbedtls_md_hmac(info, key, key_len, data, len, out) == 0;
}

}  // namespace tgw
}  // namespace nibegw
}  // namespace esphome
#else

namespace esphome {
namespace nibegw {
namespace tgw {

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t *out) {
  return false;
}

}  // namespace tgw
}  // namespace nibegw
}  // namespace esphome
#endif
