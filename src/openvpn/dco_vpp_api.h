/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DCO_VPP_API_H
#define DCO_VPP_API_H

#include <stdint.h>

struct dco_vpp_api;

#define DCO_VPP_KEY_LEN        32
#define DCO_VPP_NONCE_TAIL_LEN 8

/* Slot values are shared with the ovpn VPP API. */
enum dco_vpp_key_slot
{
    DCO_VPP_KEY_PRIMARY = 0,
    DCO_VPP_KEY_SECONDARY = 1,
    DCO_VPP_KEY_SLOTS = 2,
};

struct dco_vpp_keydir
{
    uint8_t key[DCO_VPP_KEY_LEN];
    uint8_t nonce_tail[DCO_VPP_NONCE_TAIL_LEN];
};

struct dco_vpp_keypair
{
    struct dco_vpp_keydir encrypt;
    struct dco_vpp_keydir decrypt;
};

struct dco_vpp_peer
{
    uint32_t sw_if_index, peer_id, tx_id;
    uint32_t local_ip, remote_ip;     /* Network byte order. */
    uint16_t local_port, remote_port; /* Host byte order. */
};

/* Synchronous, acknowledged operations on VPP's local Unix API socket.
 * Results are zero or negative errno, including the plugin's own retval. */
int dco_vpp_api_open(struct dco_vpp_api **client, const char *path);
void dco_vpp_api_close(struct dco_vpp_api *client);
int dco_vpp_api_poll(struct dco_vpp_api *client);
int dco_vpp_new_peer(struct dco_vpp_api *client, const struct dco_vpp_peer *peer);
int dco_vpp_set_peer(struct dco_vpp_api *client, const struct dco_vpp_peer *peer);
int dco_vpp_del_peer(struct dco_vpp_api *client, const struct dco_vpp_peer *peer);
int dco_vpp_new_key(struct dco_vpp_api *client, const struct dco_vpp_peer *peer,
                    uint8_t slot, uint8_t key_id, const struct dco_vpp_keypair *key);
int dco_vpp_swap_keys(struct dco_vpp_api *client, const struct dco_vpp_peer *peer);
int dco_vpp_del_key(struct dco_vpp_api *client, const struct dco_vpp_peer *peer, uint8_t slot);
#endif
