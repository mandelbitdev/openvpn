/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DCO_VPP_H
#define DCO_VPP_H

struct context;
struct tls_multi;
struct key_state;
struct key2;

#ifdef ENABLE_DCO_VPP
void dco_vpp_capture_key(struct tls_multi *multi, struct key_state *ks,
                         const struct key2 *keys, int direction, const char *cipher);
void dco_vpp_sync(struct context *c);
void dco_vpp_free(struct tls_multi *multi);
void dco_vpp_key_free(struct key_state *ks);
#else
static inline void
dco_vpp_capture_key(struct tls_multi *multi, struct key_state *ks,
                    const struct key2 *keys, int direction, const char *cipher)
{
}
static inline void
dco_vpp_sync(struct context *c)
{
}
static inline void
dco_vpp_free(struct tls_multi *multi)
{
}
static inline void
dco_vpp_key_free(struct key_state *ks)
{
}
#endif
#endif
