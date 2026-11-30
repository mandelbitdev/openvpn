/* SPDX-License-Identifier: GPL-2.0-only */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "syshead.h"

#ifdef ENABLE_DCO_VPP

#include "buffer.h"
#include "fdmisc.h"
#include "dco_vpp_api.h"

#include <poll.h>
#include <ovpn.api.vapi.h>

DEFINE_VAPI_MSG_IDS_OVPN_API_JSON;

#define DCO_VPP_API_TIMEOUT_MS      1000
#define DCO_VPP_CIPHER_AES_GCM      1
#define DCO_VPP_DATA_FORMAT_CLASSIC 0

struct dco_vpp_api
{
    vapi_ctx_t ctx;
    int fd;
    int result;
    bool done;
};

/* Keep transport errors distinct from errors returned by the plugin. */
static int
dco_vpp_api_error(vapi_error_e error)
{
    switch (error)
    {
        case VAPI_OK:
            return 0;
        case VAPI_EAGAIN:
            return -EAGAIN;
        case VAPI_ENOMEM:
            return -ENOMEM;
        case VAPI_ENORESP:
            return -ETIMEDOUT;
        case VAPI_ECON_FAIL:
            return -ENOTCONN;
        case VAPI_EINCOMPATIBLE:
            return -EPROTO;
        case VAPI_EACCES:
            return -EACCES;
        case VAPI_ECONNRESET:
            return -ECONNRESET;
        default:
            return -EIO;
    }
}

static int64_t
dco_vpp_milliseconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int
dco_vpp_api_wait(struct dco_vpp_api *client)
{
    int64_t deadline = dco_vpp_milliseconds() + DCO_VPP_API_TIMEOUT_MS;
    while (!client->done)
    {
        vapi_error_e rv = vapi_dispatch_one_timedwait(client->ctx, 0);
        if (rv != VAPI_OK && rv != VAPI_EAGAIN)
        {
            return dco_vpp_api_error(rv);
        }
        if (client->done)
        {
            break;
        }
        int64_t remaining = deadline - dco_vpp_milliseconds();
        if (remaining <= 0)
        {
            return -ETIMEDOUT;
        }
        /* Drain any buffered messages before waiting for socket activity. */
        if (rv == VAPI_OK)
        {
            continue;
        }
        struct pollfd pfd = { .fd = client->fd, .events = POLLIN };
        int ready = poll(&pfd, 1, (int)remaining);
        if (ready < 0 && errno != EINTR)
        {
            return -errno;
        }
        if (ready > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
        {
            return -ECONNRESET;
        }
    }
    return client->result;
}

/* Each generated reply type has its own callback signature. */
#define DCO_VPP_REPLY(name)                                                            \
    static vapi_error_e name##_reply(vapi_ctx_t ctx, void *opaque, vapi_error_e rv,    \
                                     bool is_last, vapi_payload_##name##_reply *reply) \
    {                                                                                  \
        (void)ctx;                                                                     \
        (void)is_last;                                                                 \
        struct dco_vpp_api *client = opaque;                                           \
        client->result = rv == VAPI_OK ? (reply ? reply->retval : -EPROTO)             \
                                       : dco_vpp_api_error(rv);                        \
        client->done = true;                                                           \
        return VAPI_OK;                                                                \
    }
DCO_VPP_REPLY(ovpn_peer_new)
DCO_VPP_REPLY(ovpn_peer_set)
DCO_VPP_REPLY(ovpn_peer_del)
DCO_VPP_REPLY(ovpn_key_new)
DCO_VPP_REPLY(ovpn_key_swap)
DCO_VPP_REPLY(ovpn_key_del)
#undef DCO_VPP_REPLY

/* A failed send leaves the request owned by the caller. */
static int
dco_vpp_api_send_error(struct dco_vpp_api *client, void *request,
                       size_t size, vapi_error_e error)
{
    secure_memzero(request, size);
    vapi_msg_free(client->ctx, request);
    return dco_vpp_api_error(error);
}

int
dco_vpp_api_open(struct dco_vpp_api **api, const char *path)
{
    struct dco_vpp_api *client;
    *api = NULL;
    ALLOC_OBJ_CLEAR(client, struct dco_vpp_api);
    client->fd = -1;

    vapi_error_e rv = vapi_ctx_alloc(&client->ctx);
    if (rv != VAPI_OK)
    {
        free(client);
        return dco_vpp_api_error(rv);
    }
    rv = vapi_connect_ex(client->ctx, "openvpn-vpp", path, 8, 32,
                         VAPI_MODE_NONBLOCKING, true, true);
    if (rv != VAPI_OK)
    {
        /* VAPI does not close the socket after a failed connection handshake.
         * Its uninitialized socket descriptor is zero, not -1. */
        int fd;
        if (vapi_get_fd(client->ctx, &fd) == VAPI_OK && fd > 0)
        {
            close(fd);
        }
        vapi_ctx_free(client->ctx);
        free(client);
        return dco_vpp_api_error(rv);
    }
    if (vapi_get_fd(client->ctx, &client->fd) != VAPI_OK)
    {
        dco_vpp_api_close(client);
        return -EIO;
    }
    if (!set_cloexec_action(client->fd) || !set_nonblock_action(client->fd))
    {
        int ret = -errno;
        dco_vpp_api_close(client);
        return ret;
    }

    const vapi_msg_id_t required[] = {
        vapi_msg_id_ovpn_peer_new,
        vapi_msg_id_ovpn_peer_new_reply,
        vapi_msg_id_ovpn_peer_set,
        vapi_msg_id_ovpn_peer_set_reply,
        vapi_msg_id_ovpn_peer_del,
        vapi_msg_id_ovpn_peer_del_reply,
        vapi_msg_id_ovpn_key_new,
        vapi_msg_id_ovpn_key_new_reply,
        vapi_msg_id_ovpn_key_swap,
        vapi_msg_id_ovpn_key_swap_reply,
        vapi_msg_id_ovpn_key_del,
        vapi_msg_id_ovpn_key_del_reply,
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
    {
        if (!vapi_is_msg_available(client->ctx, required[i]))
        {
            dco_vpp_api_close(client);
            return -EPROTO;
        }
    }
    *api = client;
    return 0;
}

void
dco_vpp_api_close(struct dco_vpp_api *client)
{
    if (client)
    {
        vapi_disconnect(client->ctx);
        vapi_ctx_free(client->ctx);
        free(client);
    }
}

int
dco_vpp_api_poll(struct dco_vpp_api *client)
{
    for (int i = 0; i < 4; ++i)
    {
        vapi_error_e rv = vapi_dispatch_one_timedwait(client->ctx, 0);
        if (rv == VAPI_EAGAIN)
        {
            return 0;
        }
        if (rv != VAPI_OK)
        {
            return dco_vpp_api_error(rv);
        }
    }
    return 0;
}

static void
dco_vpp_endpoint(vapi_type_ovpn_endpoint *endpoint, uint32_t ip, uint16_t port)
{
    CLEAR(*endpoint);
    endpoint->address.af = ADDRESS_IP4;
    memcpy(endpoint->address.un.ip4, &ip, sizeof(ip));
    endpoint->port = port; /* VAPI performs the integer byte-order conversion. */
}

int
dco_vpp_new_peer(struct dco_vpp_api *client, const struct dco_vpp_peer *peer)
{
    vapi_msg_ovpn_peer_new *request = vapi_alloc_ovpn_peer_new(client->ctx);
    if (!request)
    {
        return -ENOMEM;
    }
    CLEAR(request->payload);
    request->payload.sw_if_index = peer->sw_if_index;
    request->payload.peer_id = peer->peer_id;
    request->payload.tx_id = peer->tx_id;
    dco_vpp_endpoint(&request->payload.remote, peer->remote_ip, peer->remote_port);
    dco_vpp_endpoint(&request->payload.local, peer->local_ip, peer->local_port);
    request->payload.protocol = IPPROTO_UDP;
    request->payload.data_format = DCO_VPP_DATA_FORMAT_CLASSIC;
    client->done = false;
    vapi_error_e rv = vapi_ovpn_peer_new(client->ctx, request, ovpn_peer_new_reply, client);
    if (rv != VAPI_OK)
    {
        return dco_vpp_api_send_error(client, request, sizeof(*request), rv);
    }
    return dco_vpp_api_wait(client);
}

int
dco_vpp_set_peer(struct dco_vpp_api *client, const struct dco_vpp_peer *peer)
{
    vapi_msg_ovpn_peer_set *request = vapi_alloc_ovpn_peer_set(client->ctx);
    if (!request)
    {
        return -ENOMEM;
    }
    CLEAR(request->payload);
    request->payload.sw_if_index = peer->sw_if_index;
    request->payload.peer_id = peer->peer_id;
    request->payload.tx_id = peer->tx_id;
    dco_vpp_endpoint(&request->payload.remote, peer->remote_ip, peer->remote_port);
    client->done = false;
    vapi_error_e rv = vapi_ovpn_peer_set(client->ctx, request, ovpn_peer_set_reply, client);
    if (rv != VAPI_OK)
    {
        return dco_vpp_api_send_error(client, request, sizeof(*request), rv);
    }
    return dco_vpp_api_wait(client);
}

int
dco_vpp_del_peer(struct dco_vpp_api *client, const struct dco_vpp_peer *peer)
{
    vapi_msg_ovpn_peer_del *request = vapi_alloc_ovpn_peer_del(client->ctx);
    if (!request)
    {
        return -ENOMEM;
    }
    CLEAR(request->payload);
    request->payload.sw_if_index = peer->sw_if_index;
    request->payload.peer_id = peer->peer_id;
    client->done = false;
    vapi_error_e rv = vapi_ovpn_peer_del(client->ctx, request, ovpn_peer_del_reply, client);
    if (rv != VAPI_OK)
    {
        return dco_vpp_api_send_error(client, request, sizeof(*request), rv);
    }
    return dco_vpp_api_wait(client);
}

int
dco_vpp_new_key(struct dco_vpp_api *client, const struct dco_vpp_peer *peer,
                uint8_t slot, uint8_t key_id, const struct dco_vpp_keypair *key)
{
    vapi_msg_ovpn_key_new *request = vapi_alloc_ovpn_key_new(client->ctx);
    if (!request)
    {
        return -ENOMEM;
    }
    CLEAR(request->payload);
    request->payload.sw_if_index = peer->sw_if_index;
    request->payload.peer_id = peer->peer_id;
    request->payload.slot = slot;
    request->payload.key_id = key_id;
    request->payload.cipher_alg = DCO_VPP_CIPHER_AES_GCM;
    request->payload.encrypt.key_length = DCO_VPP_KEY_LEN;
    request->payload.decrypt.key_length = DCO_VPP_KEY_LEN;
    memcpy(request->payload.encrypt.cipher_key, key->encrypt.key, DCO_VPP_KEY_LEN);
    memcpy(request->payload.encrypt.nonce_tail, key->encrypt.nonce_tail, DCO_VPP_NONCE_TAIL_LEN);
    memcpy(request->payload.decrypt.cipher_key, key->decrypt.key, DCO_VPP_KEY_LEN);
    memcpy(request->payload.decrypt.nonce_tail, key->decrypt.nonce_tail, DCO_VPP_NONCE_TAIL_LEN);
    client->done = false;
    vapi_error_e rv = vapi_ovpn_key_new(client->ctx, request, ovpn_key_new_reply, client);
    if (rv != VAPI_OK)
    {
        return dco_vpp_api_send_error(client, request, sizeof(*request), rv);
    }
    return dco_vpp_api_wait(client);
}

int
dco_vpp_swap_keys(struct dco_vpp_api *client, const struct dco_vpp_peer *peer)
{
    vapi_msg_ovpn_key_swap *request = vapi_alloc_ovpn_key_swap(client->ctx);
    if (!request)
    {
        return -ENOMEM;
    }
    CLEAR(request->payload);
    request->payload.sw_if_index = peer->sw_if_index;
    request->payload.peer_id = peer->peer_id;
    client->done = false;
    vapi_error_e rv = vapi_ovpn_key_swap(client->ctx, request, ovpn_key_swap_reply, client);
    if (rv != VAPI_OK)
    {
        return dco_vpp_api_send_error(client, request, sizeof(*request), rv);
    }
    return dco_vpp_api_wait(client);
}

int
dco_vpp_del_key(struct dco_vpp_api *client, const struct dco_vpp_peer *peer, uint8_t slot)
{
    vapi_msg_ovpn_key_del *request = vapi_alloc_ovpn_key_del(client->ctx);
    if (!request)
    {
        return -ENOMEM;
    }
    CLEAR(request->payload);
    request->payload.sw_if_index = peer->sw_if_index;
    request->payload.peer_id = peer->peer_id;
    request->payload.slot = slot;
    client->done = false;
    vapi_error_e rv = vapi_ovpn_key_del(client->ctx, request, ovpn_key_del_reply, client);
    if (rv != VAPI_OK)
    {
        return dco_vpp_api_send_error(client, request, sizeof(*request), rv);
    }
    return dco_vpp_api_wait(client);
}

#endif /* ENABLE_DCO_VPP */
