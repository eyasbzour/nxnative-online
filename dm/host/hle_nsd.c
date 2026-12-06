// nsd::Resolve / ResolveEx: retail Fqdn expansion in Nextendo mode (hle_nsd_backend.c); outside it they fail, as upstream's cut did. In a file of their own so that
// hle_misc.c, which tests compile alone (t_pctl, t_system_event), does not link the Nextendo backend
#include "hle.h"
#include "nsd.h"

HLE_FORCE("_ZN2nn3nsd7ResolveEPNS0_4FqdnERKS1_", "server name resolution: retail Fqdn expansion in Nextendo mode; else fails (cut)", Result, h_nsd_Resolve, void *out, const void *in) { return dm_nsd_resolve(out, in); }
HLE_FORCE("_ZN2nn3nsd9ResolveExEPNS0_4FqdnERKS1_", "server name resolution: retail Fqdn expansion in Nextendo mode; else fails (cut)", Result, h_nsd_ResolveEx, void *out, const void *in) { return dm_nsd_resolve(out, in); }
