/* matrix-soup-session-private.h - the one place a SoupSession is built
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SOUP_SESSION_PRIVATE_H
#define MATRIX_SOUP_SESSION_PRIVATE_H

#include <gio/gio.h>
#include <libsoup/soup.h>

G_BEGIN_DECLS

/**
 * matrix_soup_session_new_internal:
 * @user_agent: (nullable): the User-Agent to send, or %NULL for libsoup's default
 * @proxy_resolver: (nullable): the resolver to use, or %NULL for libsoup's default
 *
 * Builds a #SoupSession with libsoup's connection idle timer switched
 * off ("idle-timeout" 0).  Every session in matrix-glib, the core
 * library and MatrixRTC alike, must come from here.
 *
 * Why the timer is off: in libsoup 3.8.1 the idle timer's callback
 * disconnects a pooled connection without checking whether a request has
 * taken it.  Taking a connection from the pool disarms the timer with
 * g_source_set_ready_time(-1), which does nothing to a source the main
 * loop has already collected as ready in the current iteration.  A
 * request that picks up a connection in the very iteration its timer
 * falls due therefore has the connection pulled out from under it: it
 * hangs forever, or aborts in soup_message_io_get_response_istream().  A
 * long-poll /sync hits that routinely.  Re-arming the timer with
 * soup_session_set_idle_timeout() brings the race back.
 *
 * It is header-only (static inline) because the core library and the
 * separate MatrixRTC library both need it and neither may export it.
 *
 * Returns: (transfer full): a new #SoupSession
 */
static inline SoupSession *
matrix_soup_session_new_internal(
	const gchar    *user_agent,
	GProxyResolver *proxy_resolver
){
	SoupSession *session;

	session = soup_session_new_with_options("idle-timeout", 0u, NULL);
	if (user_agent != NULL)
	{
		g_object_set(session, "user-agent", user_agent, NULL);
	}
	if (proxy_resolver != NULL)
	{
		g_object_set(session, "proxy-resolver", proxy_resolver, NULL);
	}
	return session;
}

G_END_DECLS

#endif /* MATRIX_SOUP_SESSION_PRIVATE_H */
