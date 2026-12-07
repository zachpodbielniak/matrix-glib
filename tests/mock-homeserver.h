/* mock-homeserver.h - in-process scripted homeserver for hermetic tests
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A SoupServer on a random 127.0.0.1 port that answers from a script.
 * Routes match the decoded request path exactly, or by prefix when the
 * route path ends in '*'.
 * The Makefile builds each tests/test-*.c on its own, so a suite that
 * needs the mock does `#include "mock-homeserver.c"`; every helper is
 * static and G_GNUC_UNUSED so suites that use only some of them stay
 * warning-free.
 */

#ifndef MOCK_HOMESERVER_H
#define MOCK_HOMESERVER_H

#include <libsoup/soup.h>
#include "matrix-glib.h"

typedef struct _MockHomeserver MockHomeserver;

/* One request as the mock saw it. */
typedef struct
{
	gchar *method;
	gchar *path;
	gchar *query;          /* raw query string or NULL */
	gchar *body;           /* NUL-terminated copy of the request body */
	gchar *authorization;  /* Authorization header or NULL */
	gchar *content_type;
} MockRequest;

/* A custom handler: sets status/body on @msg itself. */
typedef void (*MockHandler)(MockHomeserver    *mock,
                            SoupServerMessage *msg,
                            const MockRequest *request,
                            gpointer           user_data);

G_GNUC_UNUSED static MockHomeserver *mock_homeserver_new(void);
G_GNUC_UNUSED static void mock_homeserver_free(MockHomeserver *mock);
G_GNUC_UNUSED static const gchar *mock_homeserver_get_url(MockHomeserver *mock);
G_GNUC_UNUSED static void mock_homeserver_add_response(MockHomeserver *mock,
                                                       const gchar    *method,
                                                       const gchar    *path,
                                                       guint           status,
                                                       const gchar    *body,
                                                       const gchar    *header_name,
                                                       const gchar    *header_value);
G_GNUC_UNUSED static void mock_homeserver_add_handler(MockHomeserver *mock,
                                                      const gchar    *method,
                                                      const gchar    *path,
                                                      MockHandler     handler,
                                                      gpointer        user_data);
G_GNUC_UNUSED static guint mock_homeserver_count(MockHomeserver *mock,
                                                 const gchar    *path);
G_GNUC_UNUSED static const MockRequest *mock_homeserver_last(MockHomeserver *mock,
                                                             const gchar    *path);
G_GNUC_UNUSED static GAsyncResult *mock_await(GAsyncResult **slot);
G_GNUC_UNUSED static void mock_store_result(GObject      *source,
                                            GAsyncResult *result,
                                            gpointer      user_data);
G_GNUC_UNUSED static MatrixHttp *mock_http_new(MockHomeserver *mock);

#endif /* MOCK_HOMESERVER_H */
