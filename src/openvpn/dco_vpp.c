/* SPDX-License-Identifier: GPL-2.0-only */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "syshead.h"

#ifdef ENABLE_DCO_VPP

#include "openvpn.h"
#include "forward.h"
#include "ssl.h"
#include "dco_vpp_api.h"
#include "dco_vpp.h"

#define DCO_VPP_RETRY_SECONDS 5

struct dco_vpp_key
{
    struct dco_vpp_keypair material;
    /* Distinguish rekeys when the three-bit wire key ID wraps. */
    uint64_t generation;
};

struct dco_vpp_context
{
    struct dco_vpp_api *api;
    struct dco_vpp_peer peer;
    uint64_t generation[DCO_VPP_KEY_SLOTS];
    uint8_t key_id[DCO_VPP_KEY_SLOTS];
    bool owned;
    int last_error;
    time_t retry_at;
};

void
dco_vpp_key_free(struct key_state *ks)
{
    if (ks->dco_vpp_key)
    {
        secure_memzero(ks->dco_vpp_key, sizeof(*ks->dco_vpp_key));
        free(ks->dco_vpp_key);
        ks->dco_vpp_key = NULL;
    }
}

void
dco_vpp_capture_key(struct tls_multi *multi, struct key_state *ks,
                    const struct key2 *keys, int direction, const char *cipher)
{
    static uint64_t generation;
    if (!multi->opt.dco_vpp_enabled)
    {
        return;
    }
    dco_vpp_key_free(ks);
    if (!streq(cipher_kt_name(cipher), "AES-256-GCM")
        || (ks->crypto_options.flags & CO_EPOCH_DATA_KEY_FORMAT))
    {
        msg(M_WARN, "VPP: key not exported, requires classic AES-256-GCM");
        return;
    }
    struct key_direction_state kds;
    key_direction_state_init(&kds, direction);
    ALLOC_OBJ_CLEAR(ks->dco_vpp_key, struct dco_vpp_key);
    ks->dco_vpp_key->generation = ++generation;
    memcpy(ks->dco_vpp_key->material.encrypt.key, keys->keys[kds.out_key].cipher, DCO_VPP_KEY_LEN);
    memcpy(ks->dco_vpp_key->material.encrypt.nonce_tail, keys->keys[kds.out_key].hmac, DCO_VPP_NONCE_TAIL_LEN);
    memcpy(ks->dco_vpp_key->material.decrypt.key, keys->keys[kds.in_key].cipher, DCO_VPP_KEY_LEN);
    memcpy(ks->dco_vpp_key->material.decrypt.nonce_tail, keys->keys[kds.in_key].hmac, DCO_VPP_NONCE_TAIL_LEN);
}

static int
dco_vpp_remove_key(struct dco_vpp_context *dco, uint8_t slot)
{
    if (!dco->generation[slot])
    {
        return 0;
    }
    int rv = dco_vpp_del_key(dco->api, &dco->peer, slot);
    if (rv == 0 || rv == -ENOENT)
    {
        dco->generation[slot] = 0;
        return 0;
    }
    return rv;
}

static int
dco_vpp_install_key(struct dco_vpp_context *dco, struct key_state *ks, uint8_t slot)
{
    if (dco->generation[slot] == ks->dco_vpp_key->generation)
    {
        return 0;
    }
    uint8_t other = slot == DCO_VPP_KEY_PRIMARY
                        ? DCO_VPP_KEY_SECONDARY
                        : DCO_VPP_KEY_PRIMARY;
    if (dco->generation[other] && dco->key_id[other] == ks->key_id)
    {
        int rv = dco_vpp_remove_key(dco, other);
        if (rv)
        {
            return rv;
        }
    }
    int rv = dco_vpp_new_key(dco->api, &dco->peer, slot, (uint8_t)ks->key_id,
                             &ks->dco_vpp_key->material);
    if (!rv)
    {
        dco->generation[slot] = ks->dco_vpp_key->generation;
        dco->key_id[slot] = (uint8_t)ks->key_id;
    }
    return rv;
}

static int
dco_vpp_promote_key(struct dco_vpp_context *dco)
{
    int rv = dco_vpp_swap_keys(dco->api, &dco->peer);
    if (!rv)
    {
        uint64_t generation = dco->generation[DCO_VPP_KEY_PRIMARY];
        uint8_t key_id = dco->key_id[DCO_VPP_KEY_PRIMARY];
        dco->generation[DCO_VPP_KEY_PRIMARY] = dco->generation[DCO_VPP_KEY_SECONDARY];
        dco->key_id[DCO_VPP_KEY_PRIMARY] = dco->key_id[DCO_VPP_KEY_SECONDARY];
        dco->generation[DCO_VPP_KEY_SECONDARY] = generation;
        dco->key_id[DCO_VPP_KEY_SECONDARY] = key_id;
    }
    return rv;
}

static int
dco_vpp_update_keys(struct dco_vpp_context *dco, struct tls_multi *multi,
                    struct key_state *primary)
{
    struct key_state *secondary = NULL;
    if (!primary || !primary->dco_vpp_key)
    {
        int rv = dco_vpp_remove_key(dco, DCO_VPP_KEY_PRIMARY);
        if (rv)
        {
            return rv;
        }
        return dco_vpp_remove_key(dco, DCO_VPP_KEY_SECONDARY);
    }
    for (int i = 0; i < KEY_SCAN_SIZE; ++i)
    {
        struct key_state *ks = get_key_scan(multi, i);
        if (ks != primary && ks->state >= S_GENERATED_KEYS
            && ks->authenticated == KS_AUTH_TRUE && ks->dco_vpp_key)
        {
            secondary = ks;
            break;
        }
    }
    int rv = 0;
    if (dco->generation[DCO_VPP_KEY_SECONDARY] == primary->dco_vpp_key->generation)
    {
        rv = dco_vpp_promote_key(dco);
    }
    else if (dco->generation[DCO_VPP_KEY_PRIMARY] != primary->dco_vpp_key->generation)
    {
        if (secondary && dco->generation[DCO_VPP_KEY_PRIMARY] == secondary->dco_vpp_key->generation)
        {
            rv = dco_vpp_install_key(dco, primary, DCO_VPP_KEY_SECONDARY);
            if (!rv)
            {
                rv = dco_vpp_promote_key(dco);
            }
        }
        else
        {
            rv = dco_vpp_install_key(dco, primary, DCO_VPP_KEY_PRIMARY);
        }
    }
    if (rv)
    {
        return rv;
    }
    if (secondary)
    {
        return dco_vpp_install_key(dco, secondary, DCO_VPP_KEY_SECONDARY);
    }
    return dco_vpp_remove_key(dco, DCO_VPP_KEY_SECONDARY);
}

static int
dco_vpp_get_peer_config(struct context *c, struct dco_vpp_peer *peer)
{
    struct tls_multi *multi = c->c2.tls_multi;
    struct link_socket_info *info = get_link_socket_info(c);
    if (!info || !info->lsa || !info->connection_established)
    {
        return -EAGAIN;
    }
    const struct sockaddr *remote = &info->lsa->actual.dest.addr.sa;
    if (!proto_is_udp(info->proto) || remote->sa_family != AF_INET || !multi->use_peer_id
        || multi->rx_peer_id >= MAX_PEER_ID || multi->tx_peer_id >= MAX_PEER_ID)
    {
        return -EOPNOTSUPP;
    }
    struct sockaddr_in local = { 0 };
    socklen_t length = sizeof(local);
    if (getsockname(c->c2.link_sockets[0]->sd, (struct sockaddr *)&local, &length) < 0)
    {
        return -errno;
    }
    if (local.sin_family != AF_INET)
    {
        return -EOPNOTSUPP;
    }
    struct in_addr address;
    if (inet_pton(AF_INET, c->options.vpp_local_ip, &address) != 1
        || (local.sin_addr.s_addr && local.sin_addr.s_addr != address.s_addr))
    {
        return -EINVAL;
    }
    const struct sockaddr_in *remote4 = (const struct sockaddr_in *)remote;
    CLEAR(*peer);
    peer->sw_if_index = c->options.vpp_sw_if_index;
    peer->peer_id = multi->rx_peer_id;
    peer->tx_id = multi->tx_peer_id;
    peer->local_ip = address.s_addr;
    peer->local_port = ntohs(local.sin_port);
    peer->remote_ip = remote4->sin_addr.s_addr;
    peer->remote_port = ntohs(remote4->sin_port);
    return 0;
}

static void
dco_vpp_failed(struct dco_vpp_context *dco, int rv)
{
    if (rv != dco->last_error)
    {
        msg(M_WARN, "VPP: %s (%d), VPN remains active", strerror(-rv), rv);
    }
    dco->last_error = rv;
    dco->retry_at = time(NULL) + DCO_VPP_RETRY_SECONDS;
    dco_vpp_api_close(dco->api);
    dco->api = NULL;
}

void
dco_vpp_sync(struct context *c)
{
    struct tls_multi *multi = c->c2.tls_multi;
    if (!multi || !c->options.vpp_socket)
    {
        return;
    }
    if (!multi->dco_vpp)
    {
        ALLOC_OBJ_CLEAR(multi->dco_vpp, struct dco_vpp_context);
    }
    struct dco_vpp_context *dco = multi->dco_vpp;
    struct key_state *primary = tls_select_encryption_key(multi);
    if (time(NULL) < dco->retry_at || (!dco->owned && (!primary || !primary->dco_vpp_key)))
    {
        return;
    }
    struct dco_vpp_peer peer;
    int rv = dco_vpp_get_peer_config(c, &peer);
    if (rv == -EAGAIN)
    {
        return;
    }
    if (rv)
    {
        dco_vpp_failed(dco, rv);
        return;
    }
    if (!dco->api)
    {
        rv = dco_vpp_api_open(&dco->api, c->options.vpp_socket);
        if (rv)
        {
            dco_vpp_failed(dco, rv);
            return;
        }
        /* Reconnect restores only a peer previously created by this session.
         * Never remove an unknown peer just because peer_new reports EEXIST. */
        if (dco->owned)
        {
            rv = dco_vpp_del_peer(dco->api, &dco->peer);
            if (rv && rv != -ENOENT)
            {
                dco_vpp_failed(dco, rv);
                return;
            }
            dco->owned = false;
        }
        CLEAR(dco->generation);
    }
    bool local_changed = dco->peer.sw_if_index != peer.sw_if_index
                         || dco->peer.peer_id != peer.peer_id
                         || dco->peer.local_ip != peer.local_ip
                         || dco->peer.local_port != peer.local_port;
    if (dco->owned && local_changed)
    {
        rv = dco_vpp_del_peer(dco->api, &dco->peer);
        if (rv && rv != -ENOENT)
        {
            dco_vpp_failed(dco, rv);
            return;
        }
        dco->owned = false;
        CLEAR(dco->generation);
    }
    if (!dco->owned)
    {
        rv = dco_vpp_new_peer(dco->api, &peer);
        if (!rv)
        {
            dco->peer = peer;
            dco->owned = true;
            msg(M_INFO, "VPP: peer %u on interface %u registered", peer.peer_id, peer.sw_if_index);
        }
    }
    else if (peer.tx_id != dco->peer.tx_id
             || peer.remote_ip != dco->peer.remote_ip
             || peer.remote_port != dco->peer.remote_port)
    {
        rv = dco_vpp_set_peer(dco->api, &peer);
        if (!rv)
        {
            dco->peer = peer;
        }
    }
    if (!rv)
    {
        rv = dco_vpp_update_keys(dco, multi, primary);
    }
    if (!rv)
    {
        rv = dco_vpp_api_poll(dco->api);
    }
    if (rv)
    {
        dco_vpp_failed(dco, rv);
    }
    else
    {
        if (dco->last_error)
        {
            msg(M_INFO, "VPP: API state restored");
        }
        dco->last_error = 0;
    }
}

void
dco_vpp_free(struct tls_multi *multi)
{
    struct dco_vpp_context *dco = multi->dco_vpp;
    if (!dco)
    {
        return;
    }
    if (dco->owned)
    {
        int rv = 0;
        if (!dco->api)
        {
            rv = dco_vpp_api_open(&dco->api, multi->opt.vpp_socket);
        }
        if (!rv)
        {
            rv = dco_vpp_del_peer(dco->api, &dco->peer);
        }
        if (rv && rv != -ENOENT)
        {
            msg(M_WARN, "VPP: peer %u cleanup failed: %s",
                dco->peer.peer_id, strerror(-rv));
        }
    }
    dco_vpp_api_close(dco->api);
    secure_memzero(dco, sizeof(*dco));
    free(dco);
    multi->dco_vpp = NULL;
}
#endif /* ENABLE_DCO_VPP */
