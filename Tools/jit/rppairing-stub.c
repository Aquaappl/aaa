// Fallback when Rust/Husk could not be built. Keeps KAGURA linkable; the
// on-device pairing UI then reports that pairing is unavailable.
#include "HuskRPPairing.h"
#include <stddef.h>
#include <stdint.h>

HuskRPPairing *husk_rppairing_new(const char *name, char **error) { (void)name; (void)error; return NULL; }
uint16_t husk_rppairing_port(const HuskRPPairing *session) { (void)session; return 0; }
const char *husk_rppairing_service_name(const HuskRPPairing *session) { (void)session; return NULL; }
size_t husk_rppairing_txt_count(const HuskRPPairing *session) { (void)session; return 0; }
const char *husk_rppairing_txt_key(const HuskRPPairing *session, size_t index) { (void)session; (void)index; return NULL; }
const char *husk_rppairing_txt_value(const HuskRPPairing *session, size_t index) { (void)session; (void)index; return NULL; }
int32_t husk_rppairing_accept(const HuskRPPairing *session, HuskRPPairingPinCallback pin,
                              void *context, uint8_t **plist, size_t *len,
                              char **device, char **error) {
    (void)session; (void)pin; (void)context; (void)plist; (void)len; (void)device; (void)error;
    return 1;
}
void husk_rppairing_cancel(const HuskRPPairing *session) { (void)session; }
void husk_rppairing_free(HuskRPPairing *session) { (void)session; }
void husk_rppairing_bytes_free(uint8_t *bytes, size_t len) { (void)bytes; (void)len; }
void husk_rppairing_string_free(char *string) { (void)string; }
