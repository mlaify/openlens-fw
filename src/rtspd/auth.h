/* SPDX-License-Identifier: MIT */
/* auth.h: RTSP Digest authentication for rtspd (see auth.c). */
#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>

#define AUTH_MAX_USERS 16               /* as camcfg and camhttpd */

/* The two Digest realms (#212). An HA1 is MD5(user:realm:password) and is all a Digest login
 * needs, so rtspd's file must not use the web UI's realm: then what rtspd holds can't log in to
 * camhttpd (the web UI, ONVIF, the snapshot). camcfg writes rtspd's file with RTSP_REALM and
 * refuses to write one with WEB_REALM. Clients take the realm from the challenge. */
#define WEB_REALM "camera"              /* camhttpd */
#define RTSP_REALM "camera-rtsp"        /* rtspd's /run/cam/rtspd.htdigest */

/* Loads an htdigest file ("user:realm:HA1" lines, one realm). 0 on success, -1 if no users. */
int auth_load(const char *path);

/* Usable lines past AUTH_MAX_USERS that the last successful auth_load left out (no RTSP access). */
int auth_skipped(void);

int auth_enabled(void);

/* The loaded HA1 of `user` (32 hex + NUL), or NULL if there is no such user: for a connection to
 * remember what it logged in with, and to see after a reload whether that still holds (#213). */
const char *auth_ha1(const char *user);
const char *auth_realm(void);

/* 1 if `authz` (the Authorization header value) is a valid Digest response for `method` and the
 * connection's `nonce`; `who` gets the claimed user name either way (for logs). */
int auth_check(const char *authz, const char *method, const char *nonce, char *who, size_t cap);

void md5_hex(const void *data, size_t n, char out[33]);

#endif
