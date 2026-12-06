// An online service provider: the one interface through which a third-party service (Nextendo: hle_nextendo_routes.c) steers the network-mode resolver
// (hle_net_resolve.c) and TLS client (hle_ssl_apple.m). Neither of those knows any provider: with none registered they behave exactly as upstream's.
// A provider fills one static struct and registers it from a constructor, before the guest starts; any member may be NULL (that part stays as without a provider).
// The registration is a weak definition here, so every file that includes this header, and every test that links only some of them, shares one pointer.
#pragma once
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;   // for the log
    // DNS, for every non-numeric name in online mode: -1 refuses it, 0 leaves it to the system's DNS, 1 answers the IPv4 literal written to out
    int (*resolve)(const char *host, char *out, size_t capacity);
    // TLS: whether a host may be connected to at all (SetHostName fails otherwise)
    bool (*tls_admit)(const char *host);
    // TLS: the name the server's certificate carries for this host and the CA (DER) that alone vouches for it; true only for hosts the provider routes.
    // The DER stays valid for the call (the TLS client copies it)
    bool (*tls_peer)(const char *host, char *tls_host, size_t host_capacity, const uint8_t **ca_der, size_t *ca_size);
    // TLS: an exact-service enrolled leaf (a pin) instead of a CA; the server's leaf must be these DER bytes
    bool (*tls_pin)(const char *host, char *tls_host, size_t host_capacity, const uint8_t **leaf_der, size_t *leaf_size);
    // The stand-in for the firmware certificate store when the player has none: one CA served under each built-in ID asked for. Valid for the process
    bool (*builtin_ca)(const uint8_t **ca_der, size_t *ca_size);
    // Strict X.509 checks after SecTrust's: the chain (leaf first) against the provider's CA alone, or the leaf against its pin. NULL: a pinned host fails,
    // and the provider's CA is an extra anchor beside the system's roots
    bool (*verify_chain)(const char *host, const uint8_t *anchor, size_t anchor_size, const uint8_t *const *chain, const size_t *sizes, size_t count);
    bool (*verify_pin)(const char *host, const uint8_t *pin, size_t pin_size, const uint8_t *leaf, size_t leaf_size);
} dm_online_provider;

__attribute__((weak)) const dm_online_provider *_Atomic dm_online_provider_current;
static inline void dm_online_set_provider(const dm_online_provider *provider) { atomic_store(&dm_online_provider_current, provider); }
static inline const dm_online_provider *dm_online_provider_get(void) { return atomic_load(&dm_online_provider_current); }
