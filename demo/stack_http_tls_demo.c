/* Event-driven dual-stack HTTP/1.1 (:8081) + OpenSSL TLS 1.2/1.3 HTTPS (:8443) demo.
 * Exercises non-blocking sockets (TCPIP_O_NONBLOCK), tcpip_poll(), tcpip_shutdown(),
 * built-in loopback (127.0.0.1 / ::1), and Linux TAP interop with curl.
 */
#if !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L)
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host_runtime.h"
#include "tcpip_sock.h"

#define HT_MAX_CONNS 8
#define HT_BUF_CAP 8192U

typedef struct ht_conn {
    int used;
    int fd;
    int is_tls;
    int is_client;
    int connecting;
    int tls_ready;
    int req_sent;
    int resp_done;
    int peer_eof;
    int net_shut_wr;
    int failed;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    uint8_t app_rx[HT_BUF_CAP];
    size_t app_rx_len;
    uint8_t tx_buf[HT_BUF_CAP];
    size_t tx_off;
    size_t tx_len;
    const char *cli_req;
    size_t cli_req_len;
    const char *cli_expect;
    int proto_version;
} ht_conn_t;

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int ascii_strncasecmp(const char *a, const char *b, size_t n) {
    size_t i;
    for (i = 0U; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int da = tolower((int)ca);
        int db = tolower((int)cb);
        if (da != db) return da - db;
        if (ca == '\0') return 0;
    }
    return 0;
}

static const char *find_hdr_end(const char *buf, size_t len) {
    size_t i;
    if (len < 4U) return NULL;
    for (i = 0U; i + 3U < len; i++) {
        if (buf[i] == '\r' && buf[i + 1U] == '\n' &&
            buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
            return buf + i + 4U;
        }
    }
    return NULL;
}

static size_t parse_content_length(const char *hdrs, size_t hdr_len) {
    const char *p = hdrs;
    const char *end = hdrs + hdr_len;
    while (p < end) {
        const char *eol = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t line_len = eol ? (size_t)(eol - p) : (size_t)(end - p);
        if (line_len >= 15U && ascii_strncasecmp(p, "Content-Length:", 15U) == 0) {
            const char *v = p + 15U;
            size_t val = 0U;
            while (v < p + line_len && (*v == ' ' || *v == '\t')) v++;
            while (v < p + line_len && *v >= '0' && *v <= '9') {
                val = val * 10U + (size_t)(*v - '0');
                v++;
            }
            return val;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return 0U;
}

static int build_http_response(const char *req, size_t req_len, char *out, size_t out_cap, size_t *out_len) {
    const char *hdr_end = find_hdr_end(req, req_len);
    size_t hdr_len;
    size_t content_len;
    size_t body_avail;
    const char *sp1;
    const char *sp2;
    size_t m_len, p_len;
    char method[16];
    char path[128];
    const char *status_line = "HTTP/1.1 200 OK";
    const char *ctype = "text/plain; charset=utf-8";
    const char *body = "Hello from Formal-TCPIP HTTP/TLS\n";
    size_t body_len = strlen(body);
    int n;

    if (!hdr_end) return 0;
    hdr_len = (size_t)(hdr_end - req);
    content_len = parse_content_length(req, hdr_len);
    body_avail = req_len - hdr_len;
    if (body_avail < content_len) return 0;

    sp1 = (const char *)memchr(req, ' ', hdr_len);
    if (!sp1) return -1;
    m_len = (size_t)(sp1 - req);
    if (m_len >= sizeof(method)) m_len = sizeof(method) - 1U;
    memcpy(method, req, m_len);
    method[m_len] = '\0';

    sp2 = (const char *)memchr(sp1 + 1, ' ', (size_t)(hdr_end - (sp1 + 1)));
    if (!sp2) return -1;
    p_len = (size_t)(sp2 - (sp1 + 1));
    if (p_len >= sizeof(path)) p_len = sizeof(path) - 1U;
    memcpy(path, sp1 + 1, p_len);
    path[p_len] = '\0';

    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        body = "Formal-TCPIP Dual-Stack HTTP/1.1 + OpenSSL TLS 1.2/1.3 OK\n";
        body_len = strlen(body);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        ctype = "application/json";
        body = "{\"status\":\"ok\",\"stack\":\"Formal-TCPIP\",\"modules\":18}\n";
        body_len = strlen(body);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/echo") == 0) {
        body = hdr_end;
        body_len = content_len;
    } else {
        status_line = "HTTP/1.1 404 Not Found";
        body = "Not Found\n";
        body_len = strlen(body);
    }

    n = snprintf(out, out_cap,
                 "%s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                 status_line, ctype, body_len);
    if (n < 0 || (size_t)n + body_len > out_cap) return -1;
    if (body_len > 0U) memcpy(out + n, body, body_len);
    *out_len = (size_t)n + body_len;
    return 1;
}

static int generate_self_signed_ctx(SSL_CTX **srv_out, SSL_CTX **cli_out) {
    EVP_PKEY *pkey = NULL;
    X509 *x509 = NULL;
    X509_NAME *subj = NULL;
    SSL_CTX *srv = NULL;
    SSL_CTX *cli = NULL;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    pkey = EVP_EC_gen("P-256");
#else
    {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        if (pctx && EVP_PKEY_keygen_init(pctx) > 0 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) > 0) {
            (void)EVP_PKEY_keygen(pctx, &pkey);
        }
        EVP_PKEY_CTX_free(pctx);
    }
#endif
    if (!pkey) goto fail;

    x509 = X509_new();
    if (!x509) goto fail;
    (void)ASN1_INTEGER_set(X509_get_serialNumber(x509), 1L);
    (void)X509_gmtime_adj(X509_getm_notBefore(x509), 0L);
    (void)X509_gmtime_adj(X509_getm_notAfter(x509), 3600L * 24L * 7L);
    if (X509_set_pubkey(x509, pkey) != 1) goto fail;
    subj = X509_get_subject_name(x509);
    if (!subj) goto fail;
    (void)X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                     (const unsigned char *)"tcpip-model.local", -1, -1, 0);
    (void)X509_set_issuer_name(x509, subj);
    if (X509_sign(x509, pkey, EVP_sha256()) <= 0) goto fail;

    srv = SSL_CTX_new(TLS_server_method());
    cli = SSL_CTX_new(TLS_client_method());
    if (!srv || !cli) goto fail;
    (void)SSL_CTX_set_min_proto_version(srv, TLS1_2_VERSION);
    (void)SSL_CTX_set_max_proto_version(srv, TLS1_3_VERSION);
    if (SSL_CTX_use_certificate(srv, x509) != 1) goto fail;
    if (SSL_CTX_use_PrivateKey(srv, pkey) != 1) goto fail;
    if (SSL_CTX_check_private_key(srv) != 1) goto fail;

    (void)SSL_CTX_set_min_proto_version(cli, TLS1_2_VERSION);
    (void)SSL_CTX_set_max_proto_version(cli, TLS1_3_VERSION);
    SSL_CTX_set_verify(cli, SSL_VERIFY_NONE, NULL);

    X509_free(x509);
    EVP_PKEY_free(pkey);
    *srv_out = srv;
    *cli_out = cli;
    return 0;

fail:
    if (cli) SSL_CTX_free(cli);
    if (srv) SSL_CTX_free(srv);
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    return -1;
}

static void conn_close(tcpip_sock_ctx_t *sock_ctx, ht_conn_t *c, int64_t now_ms) {
    if (!c->used) return;
    if (c->ssl) {
        SSL_free(c->ssl);
        c->ssl = NULL;
        c->rbio = NULL;
        c->wbio = NULL;
    }
    if (c->fd >= 0) {
        (void)tcpip_close(sock_ctx, c->fd, now_ms);
        c->fd = -1;
    }
    c->used = 0;
}

static int queue_tx(ht_conn_t *c, const void *data, size_t len) {
    if (len == 0U) return 0;
    if (c->tx_off == c->tx_len) {
        c->tx_off = 0U;
        c->tx_len = 0U;
    } else if (c->tx_off > 0U) {
        memmove(c->tx_buf, c->tx_buf + c->tx_off, c->tx_len - c->tx_off);
        c->tx_len -= c->tx_off;
        c->tx_off = 0U;
    }
    if (c->tx_len + len > HT_BUF_CAP) return -1;
    memcpy(c->tx_buf + c->tx_len, data, len);
    c->tx_len += len;
    return 0;
}

static void drain_wbio_to_tx(ht_conn_t *c) {
    uint8_t tmp[2048];
    int pend;
    if (!c->is_tls || !c->wbio) return;
    while ((pend = BIO_pending(c->wbio)) > 0) {
        int to_read = pend > (int)sizeof(tmp) ? (int)sizeof(tmp) : pend;
        int n = BIO_read(c->wbio, tmp, to_read);
        if (n <= 0) break;
        if (queue_tx(c, tmp, (size_t)n) != 0) {
            c->failed = 1;
            break;
        }
    }
}

static void step_conn(tcpip_sock_ctx_t *sock_ctx, ht_conn_t *c, int64_t now_ms) {
    uint8_t tmp[2048];
    if (!c->used) return;

    if (c->connecting) {
        if (!fsa_host_tcp_is_connected(sock_ctx->st, sock_ctx->fds[c->fd].slot)) {
            return;
        }
        c->connecting = 0;
    }

    (void)fsa_host_tcp_pump(sock_ctx->st, now_ms, sock_ctx->fds[c->fd].slot);

    /* 1. Drain network RX into either BIO (TLS) or app_rx (HTTP). */
    for (;;) {
        int n = tcpip_recv(sock_ctx, c->fd, tmp, sizeof(tmp), now_ms, 0U);
        if (n > 0) {
            if (c->is_tls) {
                if (BIO_write(c->rbio, tmp, n) != n) {
                    c->failed = 1;
                    break;
                }
            } else {
                size_t space = HT_BUF_CAP - 1U - c->app_rx_len;
                size_t copy_n = (size_t)n < space ? (size_t)n : space;
                if (copy_n > 0U) {
                    memcpy(c->app_rx + c->app_rx_len, tmp, copy_n);
                    c->app_rx_len += copy_n;
                    c->app_rx[c->app_rx_len] = '\0';
                }
            }
        } else if (n == 0) {
            c->peer_eof = 1;
            break;
        } else {
            break;
        }
    }

    /* 2. Step TLS handshake + SSL_read/SSL_write, or plain HTTP framing. */
    if (c->is_tls) {
        if (!c->tls_ready) {
            int rc = c->is_client ? SSL_connect(c->ssl) : SSL_accept(c->ssl);
            drain_wbio_to_tx(c);
            if (rc == 1) {
                c->tls_ready = 1;
                c->proto_version = SSL_version(c->ssl);
            } else {
                int err = SSL_get_error(c->ssl, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    c->failed = 1;
                }
            }
        }
        if (c->tls_ready) {
            if (c->is_client && !c->req_sent && c->cli_req && c->cli_req_len > 0U) {
                int wn = SSL_write(c->ssl, c->cli_req, (int)c->cli_req_len);
                drain_wbio_to_tx(c);
                if (wn > 0) c->req_sent = 1;
            }
            for (;;) {
                size_t space = HT_BUF_CAP - 1U - c->app_rx_len;
                int rn;
                if (space == 0U) break;
                rn = SSL_read(c->ssl, c->app_rx + c->app_rx_len, (int)space);
                if (rn > 0) {
                    c->app_rx_len += (size_t)rn;
                    c->app_rx[c->app_rx_len] = '\0';
                } else {
                    int err = SSL_get_error(c->ssl, rn);
                    if (err == SSL_ERROR_ZERO_RETURN) c->peer_eof = 1;
                    break;
                }
            }
            if (!c->is_client && !c->resp_done && c->app_rx_len > 0U) {
                char resp[HT_BUF_CAP];
                size_t resp_len = 0U;
                int rc = build_http_response((const char *)c->app_rx, c->app_rx_len,
                                             resp, sizeof(resp), &resp_len);
                if (rc == 1) {
                    int wn = SSL_write(c->ssl, resp, (int)resp_len);
                    (void)wn;
                    (void)SSL_shutdown(c->ssl);
                    drain_wbio_to_tx(c);
                    c->resp_done = 1;
                } else if (rc < 0) {
                    c->failed = 1;
                }
            }
            if (c->is_client && c->req_sent && !c->resp_done && c->app_rx_len > 0U) {
                const char *hend = find_hdr_end((const char *)c->app_rx, c->app_rx_len);
                if (hend) {
                    size_t hlen = (size_t)(hend - (const char *)c->app_rx);
                    size_t clen = parse_content_length((const char *)c->app_rx, hlen);
                    if (c->app_rx_len - hlen >= clen) {
                        if (!c->cli_expect || strstr((const char *)c->app_rx, c->cli_expect) != NULL) {
                            c->resp_done = 1;
                        } else {
                            c->failed = 1;
                        }
                    }
                }
            }
            drain_wbio_to_tx(c);
        }
    } else {
        if (c->is_client && !c->req_sent && c->cli_req && c->cli_req_len > 0U) {
            if (queue_tx(c, c->cli_req, c->cli_req_len) == 0) c->req_sent = 1;
            else c->failed = 1;
        }
        if (!c->is_client && !c->resp_done && c->app_rx_len > 0U) {
            char resp[HT_BUF_CAP];
            size_t resp_len = 0U;
            int rc = build_http_response((const char *)c->app_rx, c->app_rx_len,
                                         resp, sizeof(resp), &resp_len);
            if (rc == 1) {
                if (queue_tx(c, resp, resp_len) == 0) c->resp_done = 1;
                else c->failed = 1;
            } else if (rc < 0) {
                c->failed = 1;
            }
        }
        if (c->is_client && c->req_sent && !c->resp_done && c->app_rx_len > 0U) {
            const char *hend = find_hdr_end((const char *)c->app_rx, c->app_rx_len);
            if (hend) {
                size_t hlen = (size_t)(hend - (const char *)c->app_rx);
                size_t clen = parse_content_length((const char *)c->app_rx, hlen);
                if (c->app_rx_len - hlen >= clen) {
                    if (!c->cli_expect || strstr((const char *)c->app_rx, c->cli_expect) != NULL) {
                        c->resp_done = 1;
                    } else {
                        c->failed = 1;
                    }
                }
            }
        }
    }

    /* 3. Flush outgoing wire buffer. */
    if (c->tx_off < c->tx_len) {
        int sn = tcpip_send(sock_ctx, c->fd, c->tx_buf + c->tx_off, c->tx_len - c->tx_off, now_ms);
        if (sn > 0) {
            c->tx_off += (size_t)sn;
            (void)fsa_host_tcp_pump(sock_ctx->st, now_ms, sock_ctx->fds[c->fd].slot);
        }
        if (c->tx_off >= c->tx_len) {
            c->tx_off = 0U;
            c->tx_len = 0U;
        }
    }

    /* 4. Half-close server write side once full response has entered TCP send buffer. */
    if (!c->is_client && c->resp_done && c->tx_off == c->tx_len && !c->net_shut_wr) {
        if (tcpip_shutdown(sock_ctx, c->fd, TCPIP_SHUT_WR, now_ms) == 0) {
            c->net_shut_wr = 1;
        }
    }
}

static int setup_listeners(tcpip_sock_ctx_t *sock_ctx, int64_t now_ms,
                           const uint8_t ip4[4], const uint8_t ip6[16],
                           int *http4_fd, int *http6_fd, int *https4_fd, int *https6_fd) {
    tcpip_sockaddr_t a4;
    tcpip_sockaddr6_t a6;
    int one = 1;

    memset(&a4, 0, sizeof(a4));
    memcpy(a4.ip, ip4, 4U);
    memset(&a6, 0, sizeof(a6));
    memcpy(a6.ip, ip6, 16U);

    *http4_fd = tcpip_socket_af(sock_ctx, TCPIP_AF_INET, TCPIP_SOCK_STREAM);
    *https4_fd = tcpip_socket_af(sock_ctx, TCPIP_AF_INET, TCPIP_SOCK_STREAM);
    *http6_fd = tcpip_socket_af(sock_ctx, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    *https6_fd = tcpip_socket_af(sock_ctx, TCPIP_AF_INET6, TCPIP_SOCK_STREAM);
    if (*http4_fd < 0 || *https4_fd < 0 || *http6_fd < 0 || *https6_fd < 0) return -1;

    (void)tcpip_setsockopt(sock_ctx, *http6_fd, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &one, sizeof(one), now_ms);
    (void)tcpip_setsockopt(sock_ctx, *https6_fd, TCPIP_IPPROTO_IPV6, TCPIP_IPV6_V6ONLY, &one, sizeof(one), now_ms);

    (void)tcpip_fcntl(sock_ctx, *http4_fd, TCPIP_F_SETFL, TCPIP_O_NONBLOCK);
    (void)tcpip_fcntl(sock_ctx, *https4_fd, TCPIP_F_SETFL, TCPIP_O_NONBLOCK);
    (void)tcpip_fcntl(sock_ctx, *http6_fd, TCPIP_F_SETFL, TCPIP_O_NONBLOCK);
    (void)tcpip_fcntl(sock_ctx, *https6_fd, TCPIP_F_SETFL, TCPIP_O_NONBLOCK);

    a4.port = 8081U;
    if (tcpip_bind(sock_ctx, *http4_fd, &a4, now_ms) != 0 || tcpip_listen(sock_ctx, *http4_fd, 4, now_ms) != 0) return -1;
    a4.port = 8443U;
    if (tcpip_bind(sock_ctx, *https4_fd, &a4, now_ms) != 0 || tcpip_listen(sock_ctx, *https4_fd, 4, now_ms) != 0) return -1;
    a6.port = 8081U;
    if (tcpip_bind6(sock_ctx, *http6_fd, &a6, now_ms) != 0 || tcpip_listen(sock_ctx, *http6_fd, 4, now_ms) != 0) return -1;
    a6.port = 8443U;
    if (tcpip_bind6(sock_ctx, *https6_fd, &a6, now_ms) != 0 || tcpip_listen(sock_ctx, *https6_fd, 4, now_ms) != 0) return -1;
    return 0;
}

static void accept_incoming(tcpip_sock_ctx_t *sock_ctx, SSL_CTX *srv_ssl_ctx,
                            ht_conn_t conns[HT_MAX_CONNS], int listen_fd, int is_v6, int is_tls,
                            int64_t now_ms) {
    int i;
    for (;;) {
        int cfd = is_v6
            ? tcpip_accept6(sock_ctx, listen_fd, NULL, 0U)
            : tcpip_accept(sock_ctx, listen_fd, NULL, 0U);
        int stored = 0;
        if (cfd < 0) break;
        (void)tcpip_fcntl(sock_ctx, cfd, TCPIP_F_SETFL, TCPIP_O_NONBLOCK);
        for (i = 0; i < HT_MAX_CONNS; i++) {
            if (!conns[i].used) {
                memset(&conns[i], 0, sizeof(conns[i]));
                conns[i].used = 1;
                conns[i].fd = cfd;
                conns[i].is_tls = is_tls;
                if (is_tls) {
                    conns[i].ssl = SSL_new(srv_ssl_ctx);
                    conns[i].rbio = BIO_new(BIO_s_mem());
                    conns[i].wbio = BIO_new(BIO_s_mem());
                    if (!conns[i].ssl || !conns[i].rbio || !conns[i].wbio) {
                        conn_close(sock_ctx, &conns[i], now_ms);
                    } else {
                        SSL_set_bio(conns[i].ssl, conns[i].rbio, conns[i].wbio);
                        SSL_set_accept_state(conns[i].ssl);
                    }
                }
                stored = 1;
                break;
            }
        }
        if (!stored) (void)tcpip_close(sock_ctx, cfd, now_ms);
    }
}

static int run_selftest(void) {
    static const uint8_t ip4[4] = {10, 88, 0, 2};
    static const uint8_t mask4[4] = {255, 255, 255, 0};
    static const uint8_t gw4[4] = {10, 88, 0, 1};
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x88, 0x02};
    static const uint8_t ip6[16] = {0xfd, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6[16] = {0xfd, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t lo4[4] = {127, 0, 0, 1};
    static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    static const uint8_t zero6[16] = {0};

    SSL_CTX *srv_ctx = NULL, *cli_ctx = NULL;
    fsa_host_stack_t *st = NULL;
    tcpip_sock_ctx_t sock_ctx;
    ht_conn_t conns[HT_MAX_CONNS];
    int http4_fd = -1, http6_fd = -1, https4_fd = -1, https6_fd = -1;
    int64_t now_ms = 10000;
    int tls13_v4_ok = 0, tls13_v6_ok = 0, tls12_ok = 0, http_v4_ok = 0, http_v6_ok = 0;

    typedef struct st_case {
        const char *name;
        int is_v6;
        int is_tls;
        int force_tls12;
        uint16_t dst_port;
        uint16_t src_port;
        const char *req;
        const char *expect;
    } st_case_t;
    static const st_case_t cases[5] = {
        {"http_v4_health", 0, 0, 0, 8081U, 51101U,
         "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
         "\"modules\":18"},
        {"http_v6_post_echo", 1, 0, 0, 8081U, 51102U,
         "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 14\r\nConnection: close\r\n\r\nTLS-ECHO-V6-OK",
         "TLS-ECHO-V6-OK"},
        {"https_v4_tls13_root", 0, 1, 0, 8443U, 51103U,
         "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
         "OpenSSL TLS 1.2/1.3 OK"},
        {"https_v6_tls13_health", 1, 1, 0, 8443U, 51104U,
         "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
         "\"status\":\"ok\""},
        {"https_v4_tls12_health", 0, 1, 1, 8443U, 51105U,
         "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
         "\"modules\":18"},
    };
    size_t ci;

    if (generate_self_signed_ctx(&srv_ctx, &cli_ctx) != 0) {
        fprintf(stderr, "generate_self_signed_ctx failed\n");
        return 1;
    }

    st = fsa_host_create(NULL, NULL, NULL);
    if (!st ||
        fsa_host_init_if(st, now_ms, ip4, mask4, gw4, mac, 1500U) != FSA_OK ||
        fsa_host_init_if6(st, now_ms, ip6, 64U, gw6, mac, 1500U) != FSA_OK ||
        tcpip_sock_init(&sock_ctx, st) != 0 ||
        setup_listeners(&sock_ctx, now_ms, zero4, zero6, &http4_fd, &http6_fd, &https4_fd, &https6_fd) != 0) {
        fprintf(stderr, "selftest init failed\n");
        if (st) fsa_host_destroy(st, now_ms);
        SSL_CTX_free(srv_ctx);
        SSL_CTX_free(cli_ctx);
        return 1;
    }

    memset(conns, 0, sizeof(conns));
    for (ci = 0U; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        const st_case_t *tc = &cases[ci];
        int cli_fd = tcpip_socket_af(&sock_ctx, tc->is_v6 ? TCPIP_AF_INET6 : TCPIP_AF_INET, TCPIP_SOCK_STREAM);
        ht_conn_t *cli_c = &conns[HT_MAX_CONNS - 1];
        int step;
        int rc_conn;
        if (cli_fd < 0) {
            fprintf(stderr, "client socket open failed on %s\n", tc->name);
            goto fail;
        }
        memset(cli_c, 0, sizeof(*cli_c));
        cli_c->used = 1;
        cli_c->fd = cli_fd;
        cli_c->is_client = 1;
        cli_c->is_tls = tc->is_tls;
        cli_c->cli_req = tc->req;
        cli_c->cli_req_len = strlen(tc->req);
        cli_c->cli_expect = tc->expect;
        if (tc->is_tls) {
            cli_c->ssl = SSL_new(cli_ctx);
            cli_c->rbio = BIO_new(BIO_s_mem());
            cli_c->wbio = BIO_new(BIO_s_mem());
            if (!cli_c->ssl || !cli_c->rbio || !cli_c->wbio) goto fail;
            if (tc->force_tls12) {
                (void)SSL_set_min_proto_version(cli_c->ssl, TLS1_2_VERSION);
                (void)SSL_set_max_proto_version(cli_c->ssl, TLS1_2_VERSION);
            }
            SSL_set_bio(cli_c->ssl, cli_c->rbio, cli_c->wbio);
            SSL_set_connect_state(cli_c->ssl);
        }
        (void)tcpip_fcntl(&sock_ctx, cli_fd, TCPIP_F_SETFL, TCPIP_O_NONBLOCK);
        if (tc->is_v6) {
            tcpip_sockaddr6_t b6, d6;
            memset(&b6, 0, sizeof(b6));
            b6.port = tc->src_port;
            (void)tcpip_bind6(&sock_ctx, cli_fd, &b6, now_ms);
            memset(&d6, 0, sizeof(d6));
            memcpy(d6.ip, lo6, 16U);
            d6.port = tc->dst_port;
            rc_conn = tcpip_connect6(&sock_ctx, cli_fd, &d6, now_ms, 0U);
        } else {
            tcpip_sockaddr_t b4, d4;
            memset(&b4, 0, sizeof(b4));
            b4.port = tc->src_port;
            (void)tcpip_bind(&sock_ctx, cli_fd, &b4, now_ms);
            memset(&d4, 0, sizeof(d4));
            memcpy(d4.ip, lo4, 4U);
            d4.port = tc->dst_port;
            rc_conn = tcpip_connect(&sock_ctx, cli_fd, &d4, now_ms, 0U);
        }
        if (rc_conn < 0) {
            if (tcpip_sock_errno(&sock_ctx) != TCPIP_EINPROGRESS) {
                fprintf(stderr, "connect failed on %s\n", tc->name);
                goto fail;
            }
            cli_c->connecting = 1;
        }

        for (step = 0; step < 60 && !cli_c->resp_done && !cli_c->failed; step++) {
            tcpip_pollfd_t pfds[HT_MAX_CONNS + 4];
            size_t nf = 0U;
            int idx;
            now_ms += 5;
            (void)fsa_host_tick(st, now_ms);

            pfds[nf].fd = http4_fd;  pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
            pfds[nf].fd = https4_fd; pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
            pfds[nf].fd = http6_fd;  pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
            pfds[nf].fd = https6_fd; pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
            for (idx = 0; idx < HT_MAX_CONNS; idx++) {
                if (conns[idx].used) {
                    pfds[nf].fd = conns[idx].fd;
                    pfds[nf].events = TCPIP_POLLIN | TCPIP_POLLOUT;
                    pfds[nf++].revents = 0;
                }
            }
            (void)tcpip_poll(&sock_ctx, pfds, nf, 0);

            accept_incoming(&sock_ctx, srv_ctx, conns, http4_fd, 0, 0, now_ms);
            accept_incoming(&sock_ctx, srv_ctx, conns, https4_fd, 0, 1, now_ms);
            accept_incoming(&sock_ctx, srv_ctx, conns, http6_fd, 1, 0, now_ms);
            accept_incoming(&sock_ctx, srv_ctx, conns, https6_fd, 1, 1, now_ms);
            for (idx = 0; idx < HT_MAX_CONNS; idx++) {
                if (conns[idx].used) {
                    step_conn(&sock_ctx, &conns[idx], now_ms);
                    if (conns[idx].failed) break;
                }
            }
            if (cli_c->failed) break;
        }

        if (!cli_c->resp_done || cli_c->failed) {
            fprintf(stderr, "selftest case %s did not complete (resp_done=%d failed=%d)\n",
                    tc->name, cli_c->resp_done, cli_c->failed);
            goto fail;
        }
        if (ci == 0U) http_v4_ok = 1;
        else if (ci == 1U) http_v6_ok = 1;
        else if (ci == 2U && cli_c->proto_version == TLS1_3_VERSION) tls13_v4_ok = 1;
        else if (ci == 3U && cli_c->proto_version == TLS1_3_VERSION) tls13_v6_ok = 1;
        else if (ci == 4U && cli_c->proto_version == TLS1_2_VERSION) tls12_ok = 1;

        for (int idx = 0; idx < HT_MAX_CONNS; idx++) {
            if (conns[idx].used) conn_close(&sock_ctx, &conns[idx], now_ms);
        }
        now_ms += 2500;
        (void)fsa_host_tick(st, now_ms);
    }

    if (!(http_v4_ok && http_v6_ok && tls13_v4_ok && tls13_v6_ok && tls12_ok)) {
        fprintf(stderr, "protocol matrix incomplete: http4=%d http6=%d tls13_4=%d tls13_6=%d tls12=%d\n",
                http_v4_ok, http_v6_ok, tls13_v4_ok, tls13_v6_ok, tls12_ok);
        goto fail;
    }

    printf("{\"schema\":\"tcpip-stack-http-tls-selftest-v1\",\"status\":\"pass\","
           "\"http_v4\":true,\"http_v6\":true,\"tls13_v4\":true,\"tls13_v6\":true,"
           "\"tls12_v4\":true,\"loopback_frames\":%llu}\n",
           (unsigned long long)fsa_host_get_loopback_frames(st));

    (void)tcpip_close(&sock_ctx, https6_fd, now_ms);
    (void)tcpip_close(&sock_ctx, http6_fd, now_ms);
    (void)tcpip_close(&sock_ctx, https4_fd, now_ms);
    (void)tcpip_close(&sock_ctx, http4_fd, now_ms);
    fsa_host_destroy(st, now_ms);
    SSL_CTX_free(srv_ctx);
    SSL_CTX_free(cli_ctx);
    return 0;

fail:
    for (int idx = 0; idx < HT_MAX_CONNS; idx++) {
        if (conns[idx].used) conn_close(&sock_ctx, &conns[idx], now_ms);
    }
    if (https6_fd >= 0) (void)tcpip_close(&sock_ctx, https6_fd, now_ms);
    if (http6_fd >= 0) (void)tcpip_close(&sock_ctx, http6_fd, now_ms);
    if (https4_fd >= 0) (void)tcpip_close(&sock_ctx, https4_fd, now_ms);
    if (http4_fd >= 0) (void)tcpip_close(&sock_ctx, http4_fd, now_ms);
    fsa_host_destroy(st, now_ms);
    SSL_CTX_free(srv_ctx);
    SSL_CTX_free(cli_ctx);
    return 1;
}

static int parse_ipv4(const char *s, uint8_t out[4]) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return -1;
    if (a > 255U || b > 255U || c > 255U || d > 255U) return -1;
    out[0] = (uint8_t)a; out[1] = (uint8_t)b; out[2] = (uint8_t)c; out[3] = (uint8_t)d;
    return 0;
}

static void write_ready_file(const char *path, const char *ifname, const uint8_t ip[4]) {
    FILE *fp;
    if (!path || !path[0]) return;
    fp = fopen(path, "w");
    if (!fp) return;
    fprintf(fp, "ifname=%s ip=%u.%u.%u.%u http=8081 https=8443\n",
            ifname, (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
    fclose(fp);
}

static int run_tap_server(const char *ifname, const uint8_t ip[4], const uint8_t gw[4],
                          int64_t duration_ms, const char *pcap_path, const char *ready_path) {
    static const uint8_t mask[4] = {255, 255, 255, 0};
    static const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x78, 0x02};
    static const uint8_t ip6[16] = {0xfd, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    static const uint8_t gw6[16] = {0xfd, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    fsa_host_pcap_t pcap;
    fsa_host_pcap_t *pcap_ptr = NULL;
    fsa_host_tap_t tap;
    fsa_host_stack_t *st = NULL;
    tcpip_sock_ctx_t sock_ctx;
    SSL_CTX *srv_ctx = NULL, *cli_ctx = NULL;
    ht_conn_t conns[HT_MAX_CONNS];
    int http4_fd = -1, http6_fd = -1, https4_fd = -1, https6_fd = -1;
    int64_t t0, deadline, t_end;
    int i;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (generate_self_signed_ctx(&srv_ctx, &cli_ctx) != 0) {
        fprintf(stderr, "generate_self_signed_ctx failed\n");
        return 1;
    }
    if (pcap_path && pcap_path[0]) {
        if (fsa_host_pcap_open(&pcap, pcap_path) != 0) {
            SSL_CTX_free(srv_ctx);
            SSL_CTX_free(cli_ctx);
            return 1;
        }
        pcap_ptr = &pcap;
    }
    if (fsa_host_tap_open(&tap, ifname, pcap_ptr) != 0) {
        fprintf(stderr, "fsa_host_tap_open(%s) failed\n", ifname);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        SSL_CTX_free(srv_ctx);
        SSL_CTX_free(cli_ctx);
        return 1;
    }
    st = fsa_host_create(fsa_host_tap_tx_fn(), &tap, NULL);
    if (!st) {
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        SSL_CTX_free(srv_ctx);
        SSL_CTX_free(cli_ctx);
        return 1;
    }
    t0 = fsa_host_monotonic_ms();
    if (fsa_host_init_if(st, t0, ip, mask, gw, mac, 1500U) != FSA_OK ||
        fsa_host_init_if6(st, t0, ip6, 64U, gw6, mac, 1500U) != FSA_OK ||
        tcpip_sock_init(&sock_ctx, st) != 0 ||
        setup_listeners(&sock_ctx, t0, ip, ip6, &http4_fd, &http6_fd, &https4_fd, &https6_fd) != 0) {
        fprintf(stderr, "TAP HTTP/TLS server init failed\n");
        fsa_host_destroy(st, t0);
        fsa_host_tap_close(&tap);
        if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
        SSL_CTX_free(srv_ctx);
        SSL_CTX_free(cli_ctx);
        return 1;
    }

    memset(conns, 0, sizeof(conns));
    write_ready_file(ready_path, tap.ifname, ip);
    printf("stack_http_tls_demo: ifname=%s ip=%u.%u.%u.%u http=8081 https=8443\n",
           tap.ifname, (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3]);
    fflush(stdout);

    deadline = (duration_ms > 0) ? (t0 + duration_ms) : INT64_MAX;
    while (!g_stop) {
        int64_t now_ms = fsa_host_monotonic_ms();
        tcpip_pollfd_t pfds[HT_MAX_CONNS + 4];
        size_t nf = 0U;
        if (now_ms >= deadline) break;

        (void)fsa_host_tap_poll(&tap, st, 2);
        now_ms = fsa_host_monotonic_ms();
        (void)fsa_host_tick(st, now_ms);

        pfds[nf].fd = http4_fd;  pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
        pfds[nf].fd = https4_fd; pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
        pfds[nf].fd = http6_fd;  pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
        pfds[nf].fd = https6_fd; pfds[nf].events = TCPIP_POLLIN; pfds[nf++].revents = 0;
        for (i = 0; i < HT_MAX_CONNS; i++) {
            if (conns[i].used) {
                pfds[nf].fd = conns[i].fd;
                pfds[nf].events = TCPIP_POLLIN | TCPIP_POLLOUT;
                pfds[nf++].revents = 0;
            }
        }
        (void)tcpip_poll(&sock_ctx, pfds, nf, 0);

        accept_incoming(&sock_ctx, srv_ctx, conns, http4_fd, 0, 0, now_ms);
        accept_incoming(&sock_ctx, srv_ctx, conns, https4_fd, 0, 1, now_ms);
        accept_incoming(&sock_ctx, srv_ctx, conns, http6_fd, 1, 0, now_ms);
        accept_incoming(&sock_ctx, srv_ctx, conns, https6_fd, 1, 1, now_ms);

        for (i = 0; i < HT_MAX_CONNS; i++) {
            if (!conns[i].used) continue;
            step_conn(&sock_ctx, &conns[i], now_ms);
            if (conns[i].failed || (conns[i].peer_eof && conns[i].tx_off == conns[i].tx_len && conns[i].resp_done)) {
                conn_close(&sock_ctx, &conns[i], now_ms);
            }
        }
    }

    t_end = fsa_host_monotonic_ms();
    for (i = 0; i < HT_MAX_CONNS; i++) {
        if (conns[i].used) conn_close(&sock_ctx, &conns[i], t_end);
    }
    (void)tcpip_close(&sock_ctx, https6_fd, t_end);
    (void)tcpip_close(&sock_ctx, http6_fd, t_end);
    (void)tcpip_close(&sock_ctx, https4_fd, t_end);
    (void)tcpip_close(&sock_ctx, http4_fd, t_end);
    fsa_host_destroy(st, t_end);
    fsa_host_tap_close(&tap);
    if (pcap_ptr) fsa_host_pcap_close(pcap_ptr);
    SSL_CTX_free(srv_ctx);
    SSL_CTX_free(cli_ctx);
    return 0;
}

int main(int argc, char **argv) {
    int mode_selftest = 0;
    int mode_tap = 0;
    const char *ifname = "fsa1";
    const char *pcap_path = NULL;
    const char *ready_path = NULL;
    uint8_t ip[4] = {10, 78, 0, 2};
    uint8_t gw[4] = {10, 78, 0, 1};
    int64_t duration_ms = 20000;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--selftest") == 0) {
            mode_selftest = 1;
        } else if (strcmp(argv[i], "--tap") == 0) {
            mode_tap = 1;
        } else if (strcmp(argv[i], "--ifname") == 0 && i + 1 < argc) {
            ifname = argv[++i];
        } else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) {
            if (parse_ipv4(argv[++i], ip) != 0) return 2;
        } else if (strcmp(argv[i], "--gw") == 0 && i + 1 < argc) {
            if (parse_ipv4(argv[++i], gw) != 0) return 2;
        } else if (strcmp(argv[i], "--duration-ms") == 0 && i + 1 < argc) {
            duration_ms = strtoll(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pcap") == 0 && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_path = argv[++i];
        } else {
            fprintf(stderr, "usage: %s [--selftest | --tap ...]\n", argv[0]);
            return 2;
        }
    }

    if (mode_tap) {
        return run_tap_server(ifname, ip, gw, duration_ms, pcap_path, ready_path);
    }
    (void)mode_selftest;
    return run_selftest();
}
