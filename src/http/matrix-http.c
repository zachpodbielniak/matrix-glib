/* matrix-http.c - client-server API transport on libsoup 3
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every byte matrix-glib exchanges with a homeserver goes through this
 * file, so the transport rules live here and nowhere else:
 *
 *   - https only; plain http only for loopback hosts and only when the
 *     object was created with allow_insecure_loopback.  TLS verification
 *     is libsoup's default and is never relaxed.
 *   - The access token is sent only to the homeserver's origin.
 *     libsoup's automatic redirects are disabled for every message, so a
 *     3xx can never carry the Authorization header elsewhere; the one
 *     redirect discovery may follow is followed by hand, without
 *     credentials, after re-validating the target.
 *   - Response bodies are read in chunks against a size cap, then parsed
 *     as JSON; anything that is not a JSON object is a protocol error.
 *   - Rate limiting (429 / M_LIMIT_EXCEEDED) is retried a bounded number
 *     of times with capped exponential back-off and jitter, honouring
 *     retry_after_ms / Retry-After, and the wait is cancellable.
 *   - Tokens never reach a log line or a GError message; buffers that
 *     carried request or response bodies are wiped.
 *   - Every request runs on one main context: the transport's own
 *     (#MatrixHttp:main-context).  libsoup and GIO attach their sources to
 *     the thread-default context of the moment, and libsoup's queue only
 *     moves a message while the context it was sent under is
 *     thread-default.  So our context must be thread-default both when an
 *     attempt starts and while it is iterated.  An attempt started with
 *     another context thread-default is refused (a warning and an error).
 *     Iterating ours without it being thread-default while a request is in
 *     flight is reported by a guard source (ContextGuard) with a warning.
 *     Neither is ever a silent hang.  The SoupSession is made lazily, by
 *     the first attempt, so it too is born under our context.
 */

#include "matrix-glib.h"
#include "http/matrix-http-private.h"
#include "http/matrix-soup-session-private.h"
#include "util/matrix-util-private.h"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <libsoup/soup.h>

#define READ_CHUNK_SIZE   (64 * 1024)
/* A connection that leads nowhere is noticed after about this long, also
 * while it only waits: see on_network_event(). */
#define DEAD_AFTER_MS     (30000)
#define KEEPALIVE_IDLE_S  (20)
#define KEEPALIVE_EVERY_S (5)
#define KEEPALIVE_PROBES  (2)
#define CONNECT_REPEATS   (4)   /* after 1, 2, 4 and 8 s; given up after 31 */
/* Response bodies at least this large are parsed on a worker thread. */
#define MATRIX_HTTP_THREADED_PARSE_MIN (256 * 1024)
#define BACKOFF_BASE_MS   (500)

struct _MatrixHttp
{
	GObject      parent_instance;

	SoupSession *session;          /* NULL until the first request */
	GMainContext *context;         /* every request runs here (main-context) */
	gchar       *homeserver;
	GUri        *homeserver_uri;
	gchar       *access_token;
	gchar       *user_agent;
	guint64      max_response_size;
	guint        max_retries;
	gboolean     allow_insecure_loopback;
	gchar       *proxy;            /* NULL: the system default resolver */
	GProxyResolver *resolver;      /* what the session uses */
	guint        timeout;          /* seconds per ordinary request; 0: none */
	gboolean     refreshing;       /* the client is refreshing the access token */
	GPtrArray   *parked;           /* GTask: requests waiting for the new token */
	guint        in_flight;        /* requests started and not yet freed */
	GSource     *guard;            /* ContextGuard while in_flight > 0 */
};

enum
{
	PROP_0,
	PROP_HOMESERVER,
	PROP_ACCESS_TOKEN,
	PROP_USER_AGENT,
	PROP_ALLOW_INSECURE_LOOPBACK,
	PROP_MAX_RESPONSE_SIZE,
	PROP_MAX_RETRIES,
	PROP_PROXY,
	PROP_TIMEOUT,
	PROP_MAIN_CONTEXT,
	N_PROPS
};

enum
{
	SIGNAL_TOKEN_INVALID,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixHttp, matrix_http, G_TYPE_OBJECT)

/**
 * matrix_http_flags_get_type:
 *
 * Registers #MatrixHttpFlags.
 *
 * Returns: the #GType of #MatrixHttpFlags
 */
GType
matrix_http_flags_get_type(void)
{
	static gsize type_id = 0;
	static const GFlagsValue values[] = {
		{ MATRIX_HTTP_FLAG_NONE, "MATRIX_HTTP_FLAG_NONE", "none" },
		{ MATRIX_HTTP_FLAG_NO_AUTH, "MATRIX_HTTP_FLAG_NO_AUTH", "no-auth" },
		{ MATRIX_HTTP_FLAG_ACCEPT_UIA, "MATRIX_HTTP_FLAG_ACCEPT_UIA", "accept-uia" },
		{ MATRIX_HTTP_FLAG_FOLLOW_REDIRECT, "MATRIX_HTTP_FLAG_FOLLOW_REDIRECT", "follow-redirect" },
		{ MATRIX_HTTP_FLAG_NO_RETRY, "MATRIX_HTTP_FLAG_NO_RETRY", "no-retry" },
		{ MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY, "MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY", "allow-empty-body" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
	{
		GType id;

		id = g_flags_register_static(g_intern_static_string("MatrixHttpFlags"), values);
		g_once_init_leave(&type_id, id);
	}
	return (GType)type_id;
}

/* ── URL policy ──────────────────────────────────────────────────────── */

/*
 * matrix_http_host_is_loopback:
 * "localhost", any 127.0.0.0/8 address or ::1.  Names other than the
 * literal "localhost" are never trusted to resolve to loopback.
 */
gboolean
matrix_http_host_is_loopback(
	const gchar *host
){
	g_autoptr(GInetAddress) address = NULL;
	g_autofree gchar *bare = NULL;
	gsize len;

	if (host == NULL || *host == '\0')
		return FALSE;
	if (g_ascii_strcasecmp(host, "localhost") == 0)
		return TRUE;

	/* GUri may hand back an IPv6 literal with or without brackets. */
	len = strlen(host);
	if (host[0] == '[' && len > 2 && host[len - 1] == ']')
		bare = g_strndup(host + 1, len - 2);
	else
		bare = g_strdup(host);

	address = g_inet_address_new_from_string(bare);
	if (address == NULL)
		return FALSE;
	return g_inet_address_get_is_loopback(address);
}

static gint
uri_effective_port(
	GUri *uri
){
	gint port;

	port = g_uri_get_port(uri);
	if (port > 0)
		return port;
	return g_ascii_strcasecmp(g_uri_get_scheme(uri), "https") == 0 ? 443 : 80;
}

/* Same scheme, host (case-insensitive) and effective port. */
static gboolean
uri_same_origin(
	GUri *a,
	GUri *b
){
	if (a == NULL || b == NULL)
		return FALSE;
	if (g_ascii_strcasecmp(g_uri_get_scheme(a), g_uri_get_scheme(b)) != 0)
		return FALSE;
	if (g_uri_get_host(a) == NULL || g_uri_get_host(b) == NULL ||
	    g_ascii_strcasecmp(g_uri_get_host(a), g_uri_get_host(b)) != 0)
		return FALSE;
	return uri_effective_port(a) == uri_effective_port(b);
}

static GUri *
parse_checked_url(
	const gchar *url,
	gboolean     allow_insecure_loopback,
	GError     **error
){
	g_autoptr(GUri) uri = NULL;
	const gchar *scheme;
	const gchar *host;

	if (url == NULL || *url == '\0')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "URL is empty");
		return NULL;
	}
	uri = g_uri_parse(url, G_URI_FLAGS_ENCODED, NULL);
	if (uri == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "URL is not well-formed");
		return NULL;
	}

	scheme = g_uri_get_scheme(uri);
	host = g_uri_get_host(uri);
	if (host == NULL || *host == '\0')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "URL has no host");
		return NULL;
	}
	/* Credentials embedded in a URL would be sent in the clear to logs. */
	if (g_uri_get_userinfo(uri) != NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "URL must not contain user information");
		return NULL;
	}

	if (g_ascii_strcasecmp(scheme, "https") == 0)
		return g_steal_pointer(&uri);

	if (g_ascii_strcasecmp(scheme, "http") == 0)
	{
		if (!matrix_http_host_is_loopback(host))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Plain http:// is refused for non-loopback hosts; use https://");
			return NULL;
		}
		if (!allow_insecure_loopback)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Plain http:// to a loopback host requires allow-insecure-loopback");
			return NULL;
		}
		return g_steal_pointer(&uri);
	}

	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                    "Unsupported URL scheme; only https:// is accepted");
	return NULL;
}

/**
 * matrix_http_check_url:
 * @url: an absolute URL
 * @allow_insecure_loopback: accept `http://` for loopback hosts
 * @error: return location for a #GError
 *
 * Applies the transport policy to @url: it must be an absolute `https://`
 * URL with a host and no user information, or a `http://` URL whose host
 * is `localhost`, in 127.0.0.0/8 or `::1` when @allow_insecure_loopback is
 * %TRUE.  Everything else fails with %MATRIX_ERROR_INVALID_ARGUMENT.
 *
 * Returns: %TRUE if @url may be used
 */
gboolean
matrix_http_check_url(
	const gchar *url,
	gboolean     allow_insecure_loopback,
	GError     **error
){
	g_autoptr(GUri) uri = NULL;

	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	uri = parse_checked_url(url, allow_insecure_loopback, error);
	return uri != NULL;
}

/* ── GObject boilerplate ─────────────────────────────────────────────── */

static void
matrix_http_finalize(
	GObject *object
){
	MatrixHttp *self;

	self = MATRIX_HTTP(object);
	g_clear_object(&self->session);
	if (self->guard != NULL)
	{
		g_source_destroy(self->guard);
		g_clear_pointer(&self->guard, g_source_unref);
	}
	g_clear_pointer(&self->context, g_main_context_unref);
	g_clear_pointer(&self->parked, g_ptr_array_unref);
	g_clear_object(&self->resolver);
	g_clear_pointer(&self->proxy, g_free);
	g_clear_pointer(&self->homeserver, g_free);
	g_clear_pointer(&self->homeserver_uri, g_uri_unref);
	g_clear_pointer(&self->access_token, matrix_secure_free_string);
	g_clear_pointer(&self->user_agent, g_free);

	G_OBJECT_CLASS(matrix_http_parent_class)->finalize(object);
}

static void
matrix_http_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixHttp *self;

	self = MATRIX_HTTP(object);
	switch (prop_id)
	{
	case PROP_HOMESERVER:
		g_value_set_string(value, self->homeserver);
		break;
	case PROP_USER_AGENT:
		g_value_set_string(value, self->user_agent);
		break;
	case PROP_ALLOW_INSECURE_LOOPBACK:
		g_value_set_boolean(value, self->allow_insecure_loopback);
		break;
	case PROP_MAX_RESPONSE_SIZE:
		g_value_set_uint64(value, self->max_response_size);
		break;
	case PROP_MAX_RETRIES:
		g_value_set_uint(value, self->max_retries);
		break;
	case PROP_PROXY:
		g_value_set_string(value, self->proxy);
		break;
	case PROP_TIMEOUT:
		g_value_set_uint(value, self->timeout);
		break;
	case PROP_MAIN_CONTEXT:
		g_value_set_boxed(value, self->context);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
		break;
	}
}

static void
matrix_http_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixHttp *self;

	self = MATRIX_HTTP(object);
	switch (prop_id)
	{
	case PROP_ACCESS_TOKEN:
		matrix_http_set_access_token(self, g_value_get_string(value));
		break;
	case PROP_USER_AGENT:
		matrix_http_set_user_agent(self, g_value_get_string(value));
		break;
	case PROP_ALLOW_INSECURE_LOOPBACK:
		self->allow_insecure_loopback = g_value_get_boolean(value);
		break;
	case PROP_MAX_RESPONSE_SIZE:
		matrix_http_set_max_response_size(self, g_value_get_uint64(value));
		break;
	case PROP_MAX_RETRIES:
		matrix_http_set_max_retries(self, g_value_get_uint(value));
		break;
	case PROP_PROXY:
		{
			g_autoptr(GError) error = NULL;

			if (!matrix_http_set_proxy(self, g_value_get_string(value), &error))
				g_warning("Ignoring an invalid proxy: %s", error->message);
		}
		break;
	case PROP_TIMEOUT:
		matrix_http_set_timeout(self, g_value_get_uint(value));
		break;
	case PROP_MAIN_CONTEXT:
		/* construct-only; NULL is resolved in constructed() */
		self->context = g_value_dup_boxed(value);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
		break;
	}
}

/*
 * matrix_http_constructed:
 * Without an explicit #MatrixHttp:main-context the transport takes the
 * context that is thread-default while it is constructed.
 */
static void
matrix_http_constructed(
	GObject *object
){
	MatrixHttp *self;

	self = MATRIX_HTTP(object);
	if (self->context == NULL)
		self->context = g_main_context_ref_thread_default();
	G_OBJECT_CLASS(matrix_http_parent_class)->constructed(object);
}

static void
matrix_http_class_init(
	MatrixHttpClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->constructed = matrix_http_constructed;
	object_class->finalize = matrix_http_finalize;
	object_class->get_property = matrix_http_get_property;
	object_class->set_property = matrix_http_set_property;

	/**
	 * MatrixHttp:homeserver:
	 *
	 * The homeserver base URL, without a trailing slash.  Set by
	 * matrix_http_new(), which validates it.
	 */
	properties[PROP_HOMESERVER] =
		g_param_spec_string("homeserver", NULL, NULL, NULL,
		                    G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixHttp:access-token:
	 *
	 * The access token sent as `Authorization: Bearer` to the homeserver
	 * origin.  Write-only: the token can never be read back through the
	 * property system (or dumped by a property inspector).
	 */
	properties[PROP_ACCESS_TOKEN] =
		g_param_spec_string("access-token", NULL, NULL, NULL,
		                    G_PARAM_WRITABLE | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixHttp:user-agent:
	 *
	 * The `User-Agent` header value.
	 */
	properties[PROP_USER_AGENT] =
		g_param_spec_string("user-agent", NULL, NULL, NULL,
		                    G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixHttp:allow-insecure-loopback:
	 *
	 * Whether plain `http://` is accepted for loopback hosts (local
	 * development and tests).  Never affects non-loopback hosts.
	 */
	properties[PROP_ALLOW_INSECURE_LOOPBACK] =
		g_param_spec_boolean("allow-insecure-loopback", NULL, NULL, FALSE,
		                     G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixHttp:max-response-size:
	 *
	 * Largest response body accepted, in bytes; enforced while reading.
	 */
	properties[PROP_MAX_RESPONSE_SIZE] =
		g_param_spec_uint64("max-response-size", NULL, NULL, 1, G_MAXUINT32,
		                    MATRIX_HTTP_DEFAULT_MAX_RESPONSE_SIZE,
		                    G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixHttp:max-retries:
	 *
	 * How many times a rate-limited request is retried.
	 */
	properties[PROP_MAX_RETRIES] =
		g_param_spec_uint("max-retries", NULL, NULL, 0, 16,
		                  MATRIX_HTTP_DEFAULT_MAX_RETRIES,
		                  G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixHttp:proxy:
	 *
	 * The proxy every request goes through (`http://`, `https://` or
	 * `socks5://` URI), or %NULL for the system default proxy settings.
	 * See matrix_http_set_proxy().
	 */
	properties[PROP_PROXY] =
		g_param_spec_string("proxy", NULL, NULL, NULL,
		                    G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixHttp:timeout:
	 *
	 * Seconds an ordinary request (connect, send and read the whole
	 * response) may take before it fails with %MATRIX_ERROR_HTTP; 0 means
	 * no limit.  The sync long-poll uses its own, longer limit.
	 */
	properties[PROP_TIMEOUT] =
		g_param_spec_uint("timeout", NULL, NULL, 0, MATRIX_HTTP_MAX_TIMEOUT, 0,
		                  G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixHttp:main-context:
	 *
	 * The main context every request of this transport runs on: libsoup's
	 * work, the response, retries, deadlines and the completion callback.
	 * Construct-only.  %NULL at construction (the default) means the
	 * context that is thread-default while the object is constructed;
	 * reading it never gives %NULL.
	 *
	 * A request (and so every #MatrixClient call that makes one) must be
	 * started while this context is thread-default
	 * (g_main_context_push_thread_default()); iterating the context is not
	 * enough, since g_main_loop_run() does not push it.  A request started
	 * while another context is thread-default is refused: a warning is
	 * logged and it completes with %MATRIX_ERROR_INVALID_ARGUMENT on the
	 * caller's thread-default context, instead of being sent and never
	 * answered.  The attempts the transport starts by itself (rate-limit
	 * retries, the resend after a token refresh) are checked the same way
	 * and refused the same way, with a warning and
	 * %MATRIX_ERROR_INVALID_ARGUMENT, so the loop that runs this context
	 * must keep it pushed.  See matrix_http_new_with_context().
	 */
	properties[PROP_MAIN_CONTEXT] =
		g_param_spec_boxed("main-context", NULL, NULL, G_TYPE_MAIN_CONTEXT,
		                   G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixHttp::token-invalid:
	 * @self: the #MatrixHttp
	 * @soft_logout: %TRUE if the server set `soft_logout`, meaning the
	 *   session can be restored by refreshing or re-authenticating without
	 *   discarding the device (and its crypto state)
	 *
	 * Emitted when an authenticated request fails with `M_UNKNOWN_TOKEN`.
	 * A client typically refreshes the token (matrix_session_refresh_async()
	 * or matrix_login_oidc_refresh_async()) on soft logout, and signs out
	 * otherwise.  The failing request still completes with the error.
	 */
	signals[SIGNAL_TOKEN_INVALID] =
		g_signal_new("token-invalid", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST,
		             0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_BOOLEAN);
}

static void
matrix_http_init(
	MatrixHttp *self
){
	self->max_response_size = MATRIX_HTTP_DEFAULT_MAX_RESPONSE_SIZE;
	self->max_retries = MATRIX_HTTP_DEFAULT_MAX_RETRIES;
	self->user_agent = g_strdup("matrix-glib/" MATRIX_GLIB_VERSION_STRING);
	self->resolver = g_object_ref(g_proxy_resolver_get_default());
	/* The session is made by the first request, on our context. */
}

/**
 * matrix_http_new:
 * @homeserver: the homeserver base URL, e.g. `https://matrix.example.org`
 * @allow_insecure_loopback: accept `http://` for a loopback homeserver
 * @error: return location for a #GError
 *
 * Creates a transport bound to @homeserver.  The URL must pass
 * matrix_http_check_url(); a trailing slash is removed.  Requests run on
 * the context that is thread-default now (#MatrixHttp:main-context); use
 * matrix_http_new_with_context() to name another one.
 *
 * Returns: (transfer full) (nullable): a new #MatrixHttp, or %NULL if
 *   @homeserver is refused
 */
MatrixHttp *
matrix_http_new(
	const gchar *homeserver,
	gboolean     allow_insecure_loopback,
	GError     **error
){
	return matrix_http_new_with_context(homeserver, allow_insecure_loopback, NULL, error);
}

/**
 * matrix_http_new_with_context:
 * @homeserver: the homeserver base URL, e.g. `https://matrix.example.org`
 * @allow_insecure_loopback: accept `http://` for a loopback homeserver
 * @context: (nullable): the main context requests run on, or %NULL for
 *   the one that is thread-default now
 * @error: return location for a #GError
 *
 * Like matrix_http_new(), but every request runs on @context
 * (#MatrixHttp:main-context), whichever context is thread-default while
 * the transport is created.  A daemon that builds its clients on one
 * context and runs them on another passes the one it runs them on, and
 * starts requests with it thread-default.
 *
 * Returns: (transfer full) (nullable): a new #MatrixHttp, or %NULL if
 *   @homeserver is refused
 */
MatrixHttp *
matrix_http_new_with_context(
	const gchar  *homeserver,
	gboolean      allow_insecure_loopback,
	GMainContext *context,
	GError      **error
){
	g_autoptr(MatrixHttp) self = NULL;
	g_autoptr(GUri) uri = NULL;
	gchar *normalised;
	gsize len;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	uri = parse_checked_url(homeserver, allow_insecure_loopback, error);
	if (uri == NULL)
		return NULL;
	if (g_uri_get_query(uri) != NULL || g_uri_get_fragment(uri) != NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Homeserver URL must not carry a query or fragment");
		return NULL;
	}

	normalised = g_strdup(homeserver);
	len = strlen(normalised);
	while (len > 0 && normalised[len - 1] == '/')
		normalised[--len] = '\0';

	self = g_object_new(MATRIX_TYPE_HTTP,
	                    "allow-insecure-loopback", allow_insecure_loopback,
	                    "main-context", context,
	                    NULL);
	self->homeserver = normalised;
	self->homeserver_uri = g_steal_pointer(&uri);
	return g_steal_pointer(&self);
}

/**
 * matrix_http_get_homeserver:
 * @self: a #MatrixHttp
 *
 * Gets the homeserver base URL, without a trailing slash.
 *
 * Returns: (transfer none) (nullable): the homeserver URL
 */
const gchar *
matrix_http_get_homeserver(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), NULL);
	return self->homeserver;
}

/**
 * matrix_http_get_main_context:
 * @self: a #MatrixHttp
 *
 * Gets #MatrixHttp:main-context: the context every request of @self runs
 * on, and the one that must be thread-default (or being iterated by this
 * thread) when a request is started.
 *
 * Returns: (transfer none): the transport's main context
 */
GMainContext *
matrix_http_get_main_context(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), NULL);
	return self->context;
}

/**
 * matrix_http_get_allow_insecure_loopback:
 * @self: a #MatrixHttp
 *
 * Gets #MatrixHttp:allow-insecure-loopback.
 *
 * Returns: whether `http://` is accepted for loopback hosts
 */
gboolean
matrix_http_get_allow_insecure_loopback(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), FALSE);
	return self->allow_insecure_loopback;
}

/**
 * matrix_http_set_access_token:
 * @self: a #MatrixHttp
 * @access_token: (nullable): the new access token, or %NULL to clear it
 *
 * Replaces the access token.  The previous token is wiped.  There is
 * deliberately no getter.
 */
void
matrix_http_set_access_token(
	MatrixHttp  *self,
	const gchar *access_token
){
	g_return_if_fail(MATRIX_IS_HTTP(self));

	g_clear_pointer(&self->access_token, matrix_secure_free_string);
	if (access_token != NULL && *access_token != '\0')
		self->access_token = g_strdup(access_token);
}

/**
 * matrix_http_has_access_token:
 * @self: a #MatrixHttp
 *
 * Tells whether an access token is configured, without revealing it.
 *
 * Returns: %TRUE if requests will be authenticated
 */
gboolean
matrix_http_has_access_token(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), FALSE);
	return self->access_token != NULL;
}

/**
 * matrix_http_get_user_agent:
 * @self: a #MatrixHttp
 *
 * Gets the `User-Agent` header value.
 *
 * Returns: (transfer none): the user agent
 */
const gchar *
matrix_http_get_user_agent(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), NULL);
	return self->user_agent;
}

/**
 * matrix_http_set_user_agent:
 * @self: a #MatrixHttp
 * @user_agent: (nullable): the new user agent, or %NULL for the default
 *
 * Sets the `User-Agent` header value.
 */
void
matrix_http_set_user_agent(
	MatrixHttp  *self,
	const gchar *user_agent
){
	g_return_if_fail(MATRIX_IS_HTTP(self));

	g_free(self->user_agent);
	self->user_agent = g_strdup(user_agent != NULL ? user_agent
	                            : "matrix-glib/" MATRIX_GLIB_VERSION_STRING);
	if (self->session != NULL)
		g_object_set(self->session, "user-agent", self->user_agent, NULL);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_USER_AGENT]);
}

/**
 * matrix_http_get_max_response_size:
 * @self: a #MatrixHttp
 *
 * Gets #MatrixHttp:max-response-size.
 *
 * Returns: the response body cap in bytes
 */
guint64
matrix_http_get_max_response_size(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), 0);
	return self->max_response_size;
}

/**
 * matrix_http_set_max_response_size:
 * @self: a #MatrixHttp
 * @max_response_size: the cap in bytes (at least 1)
 *
 * Sets #MatrixHttp:max-response-size.
 */
void
matrix_http_set_max_response_size(
	MatrixHttp *self,
	guint64     max_response_size
){
	g_return_if_fail(MATRIX_IS_HTTP(self));
	g_return_if_fail(max_response_size > 0);

	self->max_response_size = max_response_size;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MAX_RESPONSE_SIZE]);
}

/**
 * matrix_http_get_max_retries:
 * @self: a #MatrixHttp
 *
 * Gets #MatrixHttp:max-retries.
 *
 * Returns: how many times a rate-limited request is retried
 */
guint
matrix_http_get_max_retries(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), 0);
	return self->max_retries;
}

/**
 * matrix_http_set_max_retries:
 * @self: a #MatrixHttp
 * @max_retries: retries after a rate-limited response (at most 16)
 *
 * Sets #MatrixHttp:max-retries.
 */
void
matrix_http_set_max_retries(
	MatrixHttp *self,
	guint       max_retries
){
	g_return_if_fail(MATRIX_IS_HTTP(self));
	g_return_if_fail(max_retries <= 16);

	self->max_retries = max_retries;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MAX_RETRIES]);
}

/*
 * check_proxy_uri:
 * A proxy URI must be http, https or socks5 with a host, an optional
 * port, and nothing else (no credentials, path, query or fragment).
 */
static gboolean
check_proxy_uri(
	const gchar *proxy,
	GError     **error
){
	g_autoptr(GUri) uri = NULL;
	const gchar *scheme;
	const gchar *path;

	uri = g_uri_parse(proxy, G_URI_FLAGS_NONE, NULL);
	if (uri == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The proxy is not a valid URI");
		return FALSE;
	}
	scheme = g_uri_get_scheme(uri);
	if (g_ascii_strcasecmp(scheme, "http") != 0 && g_ascii_strcasecmp(scheme, "https") != 0 &&
	    g_ascii_strcasecmp(scheme, "socks5") != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Only http://, https:// and socks5:// proxies are supported");
		return FALSE;
	}
	path = g_uri_get_path(uri);
	if (g_uri_get_host(uri) == NULL || *g_uri_get_host(uri) == '\0' || g_uri_get_userinfo(uri) != NULL ||
	    (path != NULL && *path != '\0' && strcmp(path, "/") != 0) || g_uri_get_query(uri) != NULL ||
	    g_uri_get_fragment(uri) != NULL || g_uri_get_port(uri) == 0 || g_uri_get_port(uri) > 65535)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A proxy URI is scheme://host[:port] (credentials are not supported)");
		return FALSE;
	}
	return TRUE;
}

/**
 * matrix_http_set_proxy:
 * @self: a #MatrixHttp
 * @proxy: (nullable): `http://host:port`, `https://host:port` or
 *   `socks5://host:port`, or %NULL for the system default proxy settings
 * @error: return location for a #GError
 *
 * Routes every request of this transport through @proxy: requests to the
 * homeserver, media, OAuth endpoints and anything else that uses this
 * #MatrixHttp.  A configured proxy is used for every host (loopback
 * included) and there is never a fallback to a direct connection: if the
 * proxy cannot be reached the request fails with %MATRIX_ERROR_HTTP.
 * Connections opened earlier are not reused after a change.  An invalid
 * URI is refused with %MATRIX_ERROR_INVALID_ARGUMENT and changes nothing.
 *
 * Returns: %TRUE if the proxy was set
 */
gboolean
matrix_http_set_proxy(
	MatrixHttp  *self,
	const gchar *proxy,
	GError     **error
){
	GProxyResolver *resolver;

	g_return_val_if_fail(MATRIX_IS_HTTP(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (proxy != NULL && *proxy == '\0')
		proxy = NULL;
	if (proxy != NULL && !check_proxy_uri(proxy, error))
		return FALSE;
	if (g_strcmp0(proxy, self->proxy) == 0)
		return TRUE;

	/* A resolver that only ever answers the proxy: no direct:// entry,
	 * so a failing proxy never turns into a direct connection. */
	resolver = proxy != NULL ? g_simple_proxy_resolver_new(proxy, NULL) : g_object_ref(g_proxy_resolver_get_default());
	g_set_object(&self->resolver, resolver);
	g_object_unref(resolver);
	g_free(self->proxy);
	self->proxy = g_strdup(proxy);

	/* A fresh session (made by the next request, on our context):
	 * pooled connections of the old one bypass the new settings.
	 * Requests in flight finish on the old one. */
	matrix_http_renew_connections_internal(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_PROXY]);
	return TRUE;
}

/**
 * matrix_http_get_proxy:
 * @self: a #MatrixHttp
 *
 * Returns: (nullable): the configured proxy URI, or %NULL for the system
 *   default
 */
const gchar *
matrix_http_get_proxy(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), NULL);
	return self->proxy;
}

/**
 * matrix_http_set_timeout:
 * @self: a #MatrixHttp
 * @seconds: the per-request limit in seconds (0: none; at most
 *   %MATRIX_HTTP_MAX_TIMEOUT)
 *
 * Sets #MatrixHttp:timeout.
 */
void
matrix_http_set_timeout(
	MatrixHttp *self,
	guint       seconds
){
	g_return_if_fail(MATRIX_IS_HTTP(self));
	g_return_if_fail(seconds <= MATRIX_HTTP_MAX_TIMEOUT);
	if (self->timeout == seconds)
		return;
	self->timeout = seconds;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_TIMEOUT]);
}

/**
 * matrix_http_get_timeout:
 * @self: a #MatrixHttp
 *
 * Returns: the per-request limit in seconds (0: none)
 */
guint
matrix_http_get_timeout(
	MatrixHttp *self
){
	g_return_val_if_fail(MATRIX_IS_HTTP(self), 0);
	return self->timeout;
}

/*
 * matrix_http_copy_settings_internal:
 * Gives @dst the proxy, timeout and user agent of @src (discovery makes
 * its own transports and must not bypass the caller's proxy).
 */
gboolean
matrix_http_copy_settings_internal(
	MatrixHttp *dst,
	MatrixHttp *src,
	GError    **error
){
	matrix_http_set_user_agent(dst, src->user_agent);
	matrix_http_set_timeout(dst, src->timeout);
	return matrix_http_set_proxy(dst, src->proxy, error);
}

/* ── Helpers ─────────────────────────────────────────────────────────── */

/**
 * matrix_http_escape_path_segment:
 * @segment: a raw path segment such as a room id, event id, user id or
 *   event type
 *
 * Percent-encodes @segment for use as one path component: everything
 * except the RFC 3986 unreserved characters is escaped, so `!`, `$`,
 * `:`, `@`, `/`, `?` and `#` in identifiers can never change the
 * request's path structure.
 *
 * Returns: (transfer full): the escaped segment
 */
gchar *
matrix_http_escape_path_segment(
	const gchar *segment
){
	g_return_val_if_fail(segment != NULL, NULL);
	return g_uri_escape_string(segment, NULL, FALSE);
}

/**
 * matrix_http_new_transaction_id:
 *
 * Generates a transaction id for `PUT .../send/{eventType}/{txnId}` and
 * similar idempotent endpoints.  The id combines the wall clock, a
 * process-wide counter and CSPRNG bytes, and uses only URL-safe
 * characters (`A-Z a-z 0-9 . _ -`).
 *
 * Returns: (transfer full): a new transaction id
 */
gchar *
matrix_http_new_transaction_id(void)
{
	static gint counter = 0;
	g_autofree gchar *random_part = NULL;
	gint n;

	n = g_atomic_int_add(&counter, 1);
	random_part = matrix_random_token(9, NULL);
	return g_strdup_printf("m%" G_GINT64_FORMAT ".%d.%s", g_get_real_time(), n,
	                       random_part != NULL ? random_part : "0");
}

/**
 * matrix_http_compute_backoff_ms:
 * @attempt: zero-based retry number
 * @server_retry_after_ms: the delay the server asked for, or a negative
 *   value if it gave none
 *
 * Computes how long to wait before retrying a rate-limited request.  A
 * server-supplied delay is honoured as is; otherwise the delay is
 * exponential (500 ms doubled per attempt) plus up to 50 % jitter.
 * Either way the result never exceeds %MATRIX_HTTP_MAX_RETRY_DELAY_MS.
 *
 * Returns: the delay in milliseconds
 */
guint
matrix_http_compute_backoff_ms(
	guint  attempt,
	gint64 server_retry_after_ms
){
	guint64 delay;
	guint32 jitter;

	if (server_retry_after_ms >= 0)
		return (guint)MIN(server_retry_after_ms, (gint64)MATRIX_HTTP_MAX_RETRY_DELAY_MS);

	delay = (guint64)BACKOFF_BASE_MS << MIN(attempt, 16u);
	delay = MIN(delay, (guint64)MATRIX_HTTP_MAX_RETRY_DELAY_MS);
	jitter = 0;
	if (!matrix_secure_random((guint8 *)&jitter, sizeof(jitter), NULL))
		jitter = 0;
	delay += jitter % (delay / 2 + 1);
	return (guint)MIN(delay, (guint64)MATRIX_HTTP_MAX_RETRY_DELAY_MS);
}

static gint
compare_strings(
	gconstpointer a,
	gconstpointer b
){
	return g_strcmp0(*(const gchar * const *)a, *(const gchar * const *)b);
}

/* Encodes a query/form table deterministically (sorted keys). */
static gchar *
encode_params(
	GHashTable *params
){
	g_autoptr(GPtrArray) keys = NULL;
	GHashTableIter iter;
	gpointer key;
	GString *out;
	guint i;

	keys = g_ptr_array_new();
	g_hash_table_iter_init(&iter, params);
	while (g_hash_table_iter_next(&iter, &key, NULL))
		g_ptr_array_add(keys, key);
	g_ptr_array_sort(keys, compare_strings);

	out = g_string_new(NULL);
	for (i = 0; i < keys->len; i++)
	{
		const gchar *k;
		const gchar *v;

		k = g_ptr_array_index(keys, i);
		v = g_hash_table_lookup(params, k);
		if (out->len > 0)
			g_string_append_c(out, '&');
		g_string_append_uri_escaped(out, k, NULL, FALSE);
		g_string_append_c(out, '=');
		g_string_append_uri_escaped(out, v != NULL ? v : "", NULL, FALSE);
	}
	return g_string_free(out, FALSE);
}

/*
 * matrix_http_build_url:
 * @path must be absolute, already percent-encoded per segment, and free
 * of query, fragment, whitespace and control characters; the result must
 * stay on the homeserver origin.
 */
gchar *
matrix_http_build_url(
	MatrixHttp  *self,
	const gchar *path,
	GHashTable  *query,
	GError     **error
){
	g_autofree gchar *url = NULL;
	g_autoptr(GUri) uri = NULL;
	const gchar *p;

	if (self->homeserver == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "No homeserver configured");
		return NULL;
	}
	if (path == NULL || path[0] != '/')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Request path must start with '/'");
		return NULL;
	}
	for (p = path; *p != '\0'; p++)
	{
		if ((guchar)*p <= 0x20 || (guchar)*p >= 0x7f || *p == '?' || *p == '#' || *p == '\\')
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Request path contains a character that must be percent-encoded");
			return NULL;
		}
	}

	if (query != NULL && g_hash_table_size(query) > 0)
	{
		g_autofree gchar *encoded = NULL;

		encoded = encode_params(query);
		url = g_strconcat(self->homeserver, path, "?", encoded, NULL);
	}
	else
		url = g_strconcat(self->homeserver, path, NULL);

	uri = g_uri_parse(url, G_URI_FLAGS_ENCODED, NULL);
	if (uri == NULL || !uri_same_origin(uri, self->homeserver_uri))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Request path escapes the homeserver origin");
		return NULL;
	}
	return g_steal_pointer(&url);
}

/* ── The request state machine ───────────────────────────────────────── */

typedef struct
{
	MatrixHttp      *self;
	gchar           *method;
	GUri            *uri;
	GBytes          *body;
	gchar           *content_type;
	gchar           *token;       /* secret: wiped */
	MatrixHttpFlags  flags;
	guint            attempt;
	guint            redirects;
	guint            status;
	SoupMessage     *msg;
	SoupSession        *session;       /* what the attempt runs on */
	GInputStream    *stream;
	guint8          *buf;         /* response body: wiped */
	gsize            len;
	gsize            cap;
	GSource         *timeout_source;
	GSource         *cancel_source;
	gboolean         raw;         /* return the body bytes, not JSON */
	guint64          max_size;    /* response cap for this request */
	gchar           *response_content_type;
	guint            timeout_ms;  /* per attempt; 0: none */
	GSource         *deadline_source;
	GCancellable    *op;          /* cancels the network operations */
	GCancellable    *outer;       /* the caller's cancellable */
	gulong           outer_handler;
	gboolean         timed_out;
	gboolean         session_token; /* @token is the transport's own, not an override */
	gboolean         token_retried; /* sent again once with a refreshed token */
	gboolean         superseded_retried; /* sent again once because its token had been replaced */
	GError          *parked_error;  /* its M_UNKNOWN_TOKEN, while it waits for the refresh */
} RequestData;

static void request_finished(MatrixHttp *self);

static void
request_data_clear_sources(
	RequestData *data
){
	if (data->timeout_source != NULL)
	{
		g_source_destroy(data->timeout_source);
		g_clear_pointer(&data->timeout_source, g_source_unref);
	}
	if (data->cancel_source != NULL)
	{
		g_source_destroy(data->cancel_source);
		g_clear_pointer(&data->cancel_source, g_source_unref);
	}
	if (data->deadline_source != NULL)
	{
		g_source_destroy(data->deadline_source);
		g_clear_pointer(&data->deadline_source, g_source_unref);
	}
}

static void
request_data_reset_buffer(
	RequestData *data
){
	if (data->buf != NULL)
	{
		matrix_secure_wipe(data->buf, data->cap);
		g_clear_pointer(&data->buf, g_free);
	}
	data->len = 0;
	data->cap = 0;
}

static void
request_data_free(
	gpointer user_data
){
	RequestData *data;

	data = (RequestData *)user_data;
	request_data_clear_sources(data);
	request_data_reset_buffer(data);
	if (data->outer != NULL && data->outer_handler != 0)
		g_cancellable_disconnect(data->outer, data->outer_handler);
	g_clear_object(&data->outer);
	g_clear_object(&data->op);
	if (data->self != NULL)
		request_finished(data->self);
	g_clear_object(&data->self);
	g_clear_pointer(&data->method, g_free);
	g_clear_pointer(&data->uri, g_uri_unref);
	g_clear_pointer(&data->body, g_bytes_unref);
	g_clear_pointer(&data->content_type, g_free);
	g_clear_pointer(&data->token, matrix_secure_free_string);
	g_clear_pointer(&data->response_content_type, g_free);
	g_clear_object(&data->msg);
	g_clear_object(&data->stream);
	g_clear_object(&data->session);
	g_clear_error(&data->parked_error);
	g_free(data);
}

/*
 * request_data_clear_deadline:
 * The attempt is over (its body is read): its deadline must not fire
 * into what follows, a wait for a retry or for a token refresh, where it
 * would cancel @op, and with it every later attempt.
 */
static void
request_data_clear_deadline(
	RequestData *data
){
	if (data->deadline_source == NULL)
		return;
	g_source_destroy(data->deadline_source);
	g_clear_pointer(&data->deadline_source, g_source_unref);
}

/*
 * token_is_current:
 * Whether the token this attempt carried is still the transport's.  A
 * token that was replaced (a refresh finished while the request was on
 * its way), an override, or one of a session that is gone says nothing
 * about the current session when the server refuses it.
 */
static gboolean
token_is_current(
	RequestData *data
){
	const gchar *current;
	gsize len;

	current = data->self->access_token;
	if (data->token == NULL || current == NULL)
		return FALSE;
	len = strlen(current);
	return strlen(data->token) == len && matrix_secure_equal(data->token, current, len);
}

static void start_attempt(GTask *task);

static void
return_http_error(
	GTask       *task,
	GError      *error
){
	RequestData *data;

	data = g_task_get_task_data(task);
	request_data_reset_buffer(data);
	/* Our deadline cancelled the operation: report a timeout, never a
	 * cancellation (callers treat those as "stop quietly"). */
	if (data->timed_out && g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) &&
	    (data->outer == NULL || !g_cancellable_is_cancelled(data->outer)))
	{
		g_error_free(error);
		error = g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP, "Request timed out after %u ms", data->timeout_ms);
	}

	g_task_return_error(task, error);
	g_object_unref(task);
}

static void
on_stream_closed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_input_stream_close_finish(G_INPUT_STREAM(source), result, NULL);
}

static void
close_stream(
	RequestData *data
){
	if (data->stream == NULL)
		return;
	g_input_stream_close_async(data->stream, G_PRIORITY_DEFAULT, NULL, on_stream_closed, NULL);
	g_clear_object(&data->stream);
}

static gboolean
on_retry_timeout(
	gpointer user_data
){
	GTask *task;
	RequestData *data;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	request_data_clear_sources(data);
	start_attempt(task);
	return G_SOURCE_REMOVE;
}

static gboolean
on_retry_cancelled(
	GCancellable *cancellable,
	gpointer      user_data
){
	GTask *task;
	RequestData *data;
	GError *error;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	request_data_clear_sources(data);
	error = NULL;
	g_cancellable_set_error_if_cancelled(cancellable, &error);
	return_http_error(task, error);
	return G_SOURCE_REMOVE;
}

/*
 * Waits @delay_ms on the task's main context, then retries.  A cancel
 * during the wait completes the task at once with G_IO_ERROR_CANCELLED.
 */
static void
schedule_retry(
	GTask *task,
	guint  delay_ms
){
	RequestData *data;
	GCancellable *cancellable;
	GMainContext *context;

	data = g_task_get_task_data(task);
	context = g_task_get_context(task);
	cancellable = g_task_get_cancellable(task);


	data->timeout_source = g_timeout_source_new(delay_ms);
	g_source_set_callback(data->timeout_source, on_retry_timeout, task, NULL);
	g_source_attach(data->timeout_source, context);

	if (cancellable != NULL)
	{
		data->cancel_source = g_cancellable_source_new(cancellable);
		g_source_set_callback(data->cancel_source, G_SOURCE_FUNC(on_retry_cancelled), task, NULL);
		g_source_attach(data->cancel_source, context);
	}
}

/* Retry-After in delta-seconds form; HTTP-dates are not trusted. */
static gint64
parse_retry_after_header(
	SoupMessage *msg
){
	const gchar *value;
	guint64 seconds;
	gchar *end;

	value = soup_message_headers_get_one(soup_message_get_response_headers(msg), "Retry-After");
	if (value == NULL)
		return -1;
	while (*value == ' ')
		value++;
	if (!g_ascii_isdigit(*value))
		return -1;
	seconds = g_ascii_strtoull(value, &end, 10);
	if (end == value || seconds > 3600)
		return seconds > 3600 ? MATRIX_HTTP_MAX_RETRY_DELAY_MS : -1;
	return (gint64)seconds * 1000;
}

/*
 * Builds the GError for a non-success response.  Matrix error bodies keep
 * the server's (sanitised) text; a 429 is a rate limit whatever its body
 * says; anything else becomes MATRIX_ERROR_HTTP.
 */
static GError *
error_from_response(
	RequestData *data,
	JsonNode    *root
){
	JsonObject *object;
	const gchar *errcode;

	object = root != NULL ? json_node_get_object(root) : NULL;
	errcode = matrix_json_object_get_string(object, "errcode");
	if (errcode != NULL)
	{
		g_autofree gchar *safe_code = NULL;
		g_autofree gchar *safe_text = NULL;
		MatrixServerError code;

		code = data->status == 429 ? MATRIX_SERVER_ERROR_LIMIT_EXCEEDED : matrix_server_error_from_errcode(errcode);
		safe_code = matrix_sanitize_server_text(errcode);
		safe_text = matrix_sanitize_server_text(matrix_json_object_get_string(object, "error"));

		/* Tell the client its token is gone (and whether to refresh);
		 * the refusal of a token it no longer uses is not news. */
		if (code == MATRIX_SERVER_ERROR_UNKNOWN_TOKEN && token_is_current(data))
		{
			JsonNode *soft;
			gboolean soft_logout;

			soft = json_object_get_member(object, "soft_logout");
			soft_logout = soft != NULL && JSON_NODE_HOLDS_VALUE(soft) &&
			              json_node_get_value_type(soft) == G_TYPE_BOOLEAN &&
			              json_node_get_boolean(soft);
			g_signal_emit(data->self, signals[SIGNAL_TOKEN_INVALID], 0, soft_logout);
		}

		return g_error_new(MATRIX_SERVER_ERROR, (gint)code, "%s: %s (HTTP %u)",
		                   safe_code, safe_text, data->status);
	}
	/* a proxy in front of the server may be the one that limits */
	if (data->status == 429)
		return g_error_new(MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED, "M_LIMIT_EXCEEDED: (HTTP 429)");
	/* OAuth 2.0 endpoints report {"error": "...", "error_description": "..."}. */
	if (matrix_json_object_get_string(object, "error") != NULL)
	{
		g_autofree gchar *safe_code = NULL;
		g_autofree gchar *safe_text = NULL;

		safe_code = matrix_sanitize_server_text(matrix_json_object_get_string(object, "error"));
		safe_text = matrix_sanitize_server_text(matrix_json_object_get_string(object, "error_description"));
		return g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP, "HTTP %u: %s%s%s", data->status,
		                   safe_code, *safe_text != '\0' ? ": " : "", safe_text);
	}
	return g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP, "Homeserver returned HTTP %u%s",
	                   data->status,
	                   SOUP_STATUS_IS_SUCCESSFUL(data->status) ? "" : " without a Matrix error body");
}

static void finish_parsed(GTask *task, JsonNode *root, GError *parse_error);

/*
 * ParseJob:
 * A response body handed to a worker thread for parsing.  The worker owns
 * the buffer (it was stolen from the RequestData) and wipes it.
 */
typedef struct
{
	guint8 *buf;
	gsize   len;
	gsize   cap;
} ParseJob;

static void
parse_job_free(
	gpointer user_data
){
	ParseJob *job;

	job = user_data;
	if (job->buf != NULL)
	{
		matrix_secure_wipe(job->buf, job->cap);
		g_free(job->buf);
	}
	g_free(job);
}

/* Timed JSON parse of a response body (any thread). */
static JsonNode *
parse_body(
	const guint8 *buf,
	gsize         len,
	const gchar  *where,
	GError      **error
){
	JsonNode *root;
	gint64 started;

	started = g_get_monotonic_time();
	root = matrix_json_parse_object((const gchar *)buf, len, error);
	g_debug("parsed a %u-byte response in %.1f ms%s", (guint)len, (g_get_monotonic_time() - started) / 1000.0,
	        where);
	return root;
}

/*
 * parse_in_thread:
 * The worker half of a large response: parse, wipe the body, return the
 * tree.  json-glib parsing touches nothing but the buffer and the new
 * nodes, and the GTask hands the tree back to the request's main context
 * with the needed memory barrier.
 */
static void
parse_in_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	ParseJob *job;
	JsonNode *root;
	GError *error;

	job = task_data;
	error = NULL;
	root = parse_body(job->buf, job->len, " (worker thread)", &error);
	matrix_secure_wipe(job->buf, job->cap);
	g_clear_pointer(&job->buf, g_free);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)matrix_json_node_free_wiped);
}

static void
on_parsed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GError *error;
	JsonNode *root;

	error = NULL;
	root = g_task_propagate_pointer(G_TASK(result), &error);
	finish_parsed(G_TASK(user_data), root, error);
}

static void
finish_response(
	GTask *task
){
	RequestData *data;
	g_autoptr(GTask) parse = NULL;
	GError *parse_error;
	JsonNode *root;
	ParseJob *job;

	data = g_task_get_task_data(task);
	request_data_clear_deadline(data);

	g_debug("%s %s -> HTTP %u (%u bytes)", data->method, g_uri_get_path(data->uri),
	        data->status, (guint)data->len);

	/* Raw (media) responses: a success hands the bytes over as a
	 * wipe-on-free GBytes; anything else is parsed as an error body. */
	if (data->raw && SOUP_STATUS_IS_SUCCESSFUL(data->status))
	{
		GBytes *bytes;
		const gchar *type;

		type = soup_message_headers_get_content_type(soup_message_get_response_headers(data->msg), NULL);
		g_free(data->response_content_type);
		data->response_content_type = g_strdup(type);
		bytes = matrix_secure_bytes_new(data->buf != NULL ? data->buf : (const guint8 *)"", data->len);
		request_data_reset_buffer(data);
		g_task_return_pointer(task, bytes, (GDestroyNotify)g_bytes_unref);
		g_object_unref(task);
		return;
	}

	/* A large body (a first sync can be megabytes) is parsed on a worker
	 * thread so the main loop keeps running; the rest of the request
	 * continues on the request's main context once the tree is back. */
	if (data->len >= MATRIX_HTTP_THREADED_PARSE_MIN)
	{
		job = g_new0(ParseJob, 1);
		job->buf = g_steal_pointer(&data->buf);
		job->len = data->len;
		job->cap = data->cap;
		data->len = 0;
		data->cap = 0;
		parse = g_task_new(NULL, NULL, on_parsed, task);
		g_task_set_source_tag(parse, parse_in_thread);
		g_task_set_task_data(parse, job, parse_job_free);
		g_task_run_in_thread(parse, parse_in_thread);
		return;
	}

	parse_error = NULL;
	root = data->len > 0 ? parse_body(data->buf, data->len, "", &parse_error) : NULL;
	request_data_reset_buffer(data);
	finish_parsed(task, root, parse_error);
}

/*
 * finish_parsed:
 * The rest of a JSON response once its body is parsed (@root and
 * @parse_error are taken; both NULL for an empty body): rate-limit
 * retries, success, UIA challenges and errors.
 */
static void
finish_parsed(
	GTask    *task,
	JsonNode *root_in,
	GError   *parse_error_in
){
	RequestData *data;
	g_autoptr(JsonNode) root = root_in;
	g_autoptr(GError) parse_error = parse_error_in;
	JsonObject *object;
	gboolean rate_limited;

	data = g_task_get_task_data(task);
	object = root != NULL ? json_node_get_object(root) : NULL;

	/* Rate limiting: bounded, cancellable retries. */
	rate_limited = data->status == 429 ||
	               g_strcmp0(matrix_json_object_get_string(object, "errcode"), "M_LIMIT_EXCEEDED") == 0;
	if (rate_limited && !(data->flags & MATRIX_HTTP_FLAG_NO_RETRY) &&
	    data->attempt < data->self->max_retries)
	{
		gint64 retry_after;
		guint delay;

		if (!matrix_json_object_get_int(object, "retry_after_ms", &retry_after) || retry_after < 0)
			retry_after = parse_retry_after_header(data->msg);
		delay = matrix_http_compute_backoff_ms(data->attempt, retry_after);
		g_debug("%s %s rate limited; retry %u in %u ms", data->method,
		        g_uri_get_path(data->uri), data->attempt + 1, delay);
		data->attempt++;
		schedule_retry(task, delay);
		return;
	}

	if (SOUP_STATUS_IS_SUCCESSFUL(data->status))
	{
		if (root == NULL && parse_error == NULL && (data->flags & MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY))
		{
			root = json_node_new(JSON_NODE_OBJECT);
			json_node_take_object(root, json_object_new());
		}
		if (root == NULL)
		{
			return_http_error(task, parse_error != NULL ? g_steal_pointer(&parse_error)
			                  : g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                                        "Response is not a JSON object"));
			return;
		}
		g_task_return_pointer(task, g_steal_pointer(&root), (GDestroyNotify)matrix_json_node_free_wiped);
		g_object_unref(task);
		return;
	}

	/* A UIA challenge is data, not an error, when the caller asks for it. */
	if (data->status == SOUP_STATUS_UNAUTHORIZED && (data->flags & MATRIX_HTTP_FLAG_ACCEPT_UIA) &&
	    object != NULL && json_object_has_member(object, "flows") &&
	    JSON_NODE_HOLDS_ARRAY(json_object_get_member(object, "flows")))
	{
		g_task_return_pointer(task, g_steal_pointer(&root), (GDestroyNotify)matrix_json_node_free_wiped);
		g_object_unref(task);
		return;
	}

	{
		GError *error;

		/* The token was replaced while this request was under way: it
		 * goes out again with the current one, once, and nobody is told
		 * that a token is invalid. */
		if (matrix_server_error_from_errcode(matrix_json_object_get_string(object, "errcode")) ==
		    MATRIX_SERVER_ERROR_UNKNOWN_TOKEN && data->session_token && data->token != NULL &&
		    data->self->access_token != NULL && !token_is_current(data) && !data->superseded_retried)
		{
			g_debug("%s %s: sent with a replaced access token; sending again", data->method,
			        g_uri_get_path(data->uri));
			data->superseded_retried = TRUE;
			request_data_reset_buffer(data);
			start_attempt(task);
			return;
		}

		error = error_from_response(data, root);

		/* An expired token while the client refreshes it (its
		 * ::token-invalid handler, run inside error_from_response(),
		 * started that): the request waits and goes out again with the
		 * new token, once (matrix_http_end_token_refresh_internal()). */
		if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_TOKEN) && data->token != NULL &&
		    !data->token_retried && data->self->refreshing)
		{
			g_debug("%s %s: the access token expired; waiting for the refresh", data->method,
			        g_uri_get_path(data->uri));
			request_data_reset_buffer(data);
			data->parked_error = error;
			if (data->self->parked == NULL)
				data->self->parked = g_ptr_array_new();
			g_ptr_array_add(data->self->parked, task);
		}
		else
			return_http_error(task, error);
	}
	if (root != NULL)
		matrix_json_wipe(root);
}

/**
 * matrix_http_begin_token_refresh_internal:
 * @self: a #MatrixHttp
 *
 * The client is refreshing the access token: requests that fail with
 * M_UNKNOWN_TOKEN from now on wait for it instead of failing.
 */
void
matrix_http_begin_token_refresh_internal(
	MatrixHttp *self
){
	g_return_if_fail(MATRIX_IS_HTTP(self));
	self->refreshing = TRUE;
}

/**
 * matrix_http_put_off_token_refresh_internal:
 * @self: a #MatrixHttp
 *
 * The refresh got no answer and will be tried again later.  The requests
 * that waited for it do not wait on: they fail like any request without
 * a connection (%MATRIX_ERROR_HTTP, no status), so whoever retries those
 * retries these.  Requests that hit the expired token from now on wait
 * for the next attempt.
 */
void
matrix_http_put_off_token_refresh_internal(
	MatrixHttp *self
){
	g_autoptr(GPtrArray) parked = NULL;
	guint i;

	g_return_if_fail(MATRIX_IS_HTTP(self));
	parked = g_steal_pointer(&self->parked);
	for (i = 0; parked != NULL && i < parked->len; i++)
	{
		GTask *task = g_ptr_array_index(parked, i);
		RequestData *data = g_task_get_task_data(task);

		data->status = 0;
		g_clear_error(&data->parked_error);
		return_http_error(task, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_HTTP,
		                                            "The access token expired and could not be refreshed yet: "
		                                            "the server did not answer"));
	}
}

/**
 * matrix_http_end_token_refresh_internal:
 * @self: a #MatrixHttp
 * @refreshed: whether a new access token is set
 *
 * The refresh is over.  Refreshed, every request that waited goes out
 * again with the new token (once: a second M_UNKNOWN_TOKEN fails it);
 * otherwise each fails with the M_UNKNOWN_TOKEN it got.
 */
void
matrix_http_end_token_refresh_internal(
	MatrixHttp *self,
	gboolean    refreshed
){
	g_autoptr(GPtrArray) parked = NULL;
	guint i;

	g_return_if_fail(MATRIX_IS_HTTP(self));
	self->refreshing = FALSE;
	parked = g_steal_pointer(&self->parked);
	for (i = 0; parked != NULL && i < parked->len; i++)
	{
		GTask *task = g_ptr_array_index(parked, i);
		RequestData *data = g_task_get_task_data(task);

		if (refreshed && self->access_token != NULL && !g_cancellable_is_cancelled(g_task_get_cancellable(task)))
		{
			/* start_attempt() takes the new token */
			data->token_retried = TRUE;
			g_clear_error(&data->parked_error);
			request_data_clear_sources(data);
			start_attempt(task);
		}
		else
			return_http_error(task, g_steal_pointer(&data->parked_error));
	}
}

static void
on_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	RequestData *data;
	g_autoptr(GBytes) chunk = NULL;
	GError *error;
	gsize size;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;

	chunk = g_input_stream_read_bytes_finish(G_INPUT_STREAM(source), result, &error);
	if (chunk == NULL)
	{
		close_stream(data);
		if (!g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		{
			GError *wrapped;

			wrapped = g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP,
			                      "Reading the response failed: %s", error->message);
			g_error_free(error);
			error = wrapped;
		}
		return_http_error(task, error);
		return;
	}

	size = g_bytes_get_size(chunk);
	if (size == 0)
	{
		close_stream(data);
		finish_response(task);
		return;
	}

	/* The cap is enforced on what arrives, not on what was announced. */
	if ((guint64)data->len + size > data->max_size)
	{
		close_stream(data);
		return_http_error(task, g_error_new(MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                                    "Response exceeds the %" G_GUINT64_FORMAT "-byte limit",
		                                    data->max_size));
		return;
	}
	if (data->len + size > data->cap)
	{
		guint8 *grown;
		gsize cap;

		/* Grow geometrically, never past the cap, and never leave an
		 * unwiped copy of the old buffer behind. */
		cap = MAX(data->cap * 2, data->len + size);
		cap = (gsize)MIN((guint64)cap, data->max_size);
		grown = g_malloc(cap);
		if (data->len > 0)
			memcpy(grown, data->buf, data->len);
		if (data->buf != NULL)
		{
			matrix_secure_wipe(data->buf, data->cap);
			g_free(data->buf);
		}
		data->buf = grown;
		data->cap = cap;
	}
	memcpy(data->buf + data->len, g_bytes_get_data(chunk, NULL), size);
	data->len += size;

	g_input_stream_read_bytes_async(data->stream, READ_CHUNK_SIZE, G_PRIORITY_DEFAULT,
	                                data->op, on_read, task);
}

/* Follows one redirect by hand; never with credentials. */
static gboolean
follow_redirect(
	GTask *task
){
	RequestData *data;
	const gchar *location;
	g_autoptr(GUri) target = NULL;
	g_autofree gchar *target_str = NULL;
	GError *error;

	data = g_task_get_task_data(task);
	location = soup_message_headers_get_one(soup_message_get_response_headers(data->msg), "Location");
	error = NULL;
	if (location == NULL)
	{
		return_http_error(task, g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP,
		                                    "Redirect (HTTP %u) without a Location", data->status));
		return TRUE;
	}
	target = g_uri_parse_relative(data->uri, location, G_URI_FLAGS_ENCODED, NULL);
	if (target == NULL)
	{
		return_http_error(task, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_HTTP,
		                                            "Redirect target is not a valid URL"));
		return TRUE;
	}
	target_str = g_uri_to_string(target);
	g_clear_pointer(&target, g_uri_unref);
	target = parse_checked_url(target_str, data->self->allow_insecure_loopback, &error);
	if (target == NULL)
	{
		GError *wrapped;

		wrapped = g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP, "Redirect refused: %s", error->message);
		g_error_free(error);
		return_http_error(task, wrapped);
		return TRUE;
	}

	g_uri_unref(data->uri);
	data->uri = g_steal_pointer(&target);
	data->redirects++;
	start_attempt(task);
	return TRUE;
}

static void
on_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	RequestData *data;
	GError *error;
	goffset announced;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;

	data->stream = soup_session_send_finish(SOUP_SESSION(source), result, &error);
	if (data->stream == NULL)
	{
		if (!g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		{
			GError *wrapped;

			wrapped = g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP,
			                      "Request to the homeserver failed: %s", error->message);
			g_error_free(error);
			error = wrapped;
		}
		return_http_error(task, error);
		return;
	}

	data->status = soup_message_get_status(data->msg);

	/* Redirects: one hop, unauthenticated, only when asked for. */
	if (SOUP_STATUS_IS_REDIRECTION(data->status))
	{
		close_stream(data);
		if ((data->flags & MATRIX_HTTP_FLAG_FOLLOW_REDIRECT) && data->token == NULL &&
		    data->redirects == 0)
		{
			follow_redirect(task);
			return;
		}
		return_http_error(task, g_error_new(MATRIX_ERROR, MATRIX_ERROR_HTTP,
		                                    "Unexpected redirect (HTTP %u); redirects are not followed",
		                                    data->status));
		return;
	}

	/* Refuse early when the server announces too much. */
	announced = soup_message_headers_get_content_length(soup_message_get_response_headers(data->msg));
	if (announced > 0 && (guint64)announced > data->max_size)
	{
		close_stream(data);
		return_http_error(task, g_error_new(MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                                    "Response exceeds the %" G_GUINT64_FORMAT "-byte limit",
		                                    data->max_size));
		return;
	}

	request_data_reset_buffer(data);
	g_input_stream_read_bytes_async(data->stream, READ_CHUNK_SIZE, G_PRIORITY_DEFAULT,
	                                data->op, on_read, task);
}

/*
 * on_deadline:
 * No answer in time.  The connection may lead nowhere, and with HTTP/2 the
 * next request would share it: that one gets a connection of its own.
 */
static gboolean
on_deadline(
	gpointer user_data
){
	RequestData *data;

	data = g_task_get_task_data(G_TASK(user_data));
	data->timed_out = TRUE;
	/* not when another request has already done so */
	if (data->session != NULL && data->session == data->self->session)
		matrix_http_renew_connections_internal(data->self);
	g_clear_pointer(&data->deadline_source, g_source_unref);
	g_cancellable_cancel(data->op);
	return G_SOURCE_REMOVE;
}

static void
on_outer_cancelled(
	GCancellable *cancellable,
	gpointer      user_data
){
	g_cancellable_cancel(G_CANCELLABLE(user_data));
}

/* The context that is thread-default on this thread (never NULL). */
static GMainContext *
current_context(void)
{
	GMainContext *current;

	current = g_main_context_get_thread_default();
	return current != NULL ? current : g_main_context_default();
}

/*
 * check_context:
 * Refuses an attempt started while our context is not thread-default.
 * libsoup and GIO attach every source they create (the session's queue,
 * socket watches, the GTask that answers) to the thread-default context
 * of the moment, so such an attempt would be sent, or queued, where its
 * answer is never seen.  This covers the public entry points and the
 * attempts we start ourselves (a rate-limit retry from a timer, the
 * resend after a token refresh): a timer of ours dispatched by a loop
 * that did not push the context lands here too.  Pushing the context for
 * the caller would not help: libsoup's queue moves a message only while
 * that context is thread-default *during iteration*, and a MatrixClient
 * call above us made its own GTask under the wrong context.  So: warn,
 * set @error and return %FALSE; nothing is sent.
 */
static gboolean
check_context(
	MatrixHttp *self,
	GError    **error
){
	GMainContext *current;

	current = current_context();
	if (current == self->context)
		return TRUE;
	g_warning("MatrixHttp %p: a request was started with main context %p thread-default, but the "
	          "transport runs on %p (MatrixHttp:main-context); refused.  Push the transport's context "
	          "(g_main_context_push_thread_default()) or create it with matrix_http_new_with_context()",
	          (gpointer)self, (gpointer)current, (gpointer)self->context);
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                    "Request started from a main context other than the transport's own");
	return FALSE;
}

/*
 * ContextGuard:
 * A source attached to our context while requests are in flight.  It has
 * no fd and no timeout, so it never wakes the loop by itself; its
 * prepare() runs on every iteration of the context and looks at what is
 * thread-default on the iterating thread.  If that is not our context,
 * libsoup will not move our messages: its queue skips a message whose
 * context is not thread-default, and does not look at it again until
 * something kicks the queue (the next message sent on the session, under
 * the right context).  The guard then dispatches, once per guard, to say
 * so with a warning.  It cannot rescue the request: libsoup has no public
 * way to run its queue, and its cancel path does not run it either.
 */
typedef struct
{
	GSource       source;
	GMainContext *context;  /* not a ref: the MatrixHttp owns it and the guard */
	gboolean      warned;
} ContextGuard;

static gboolean
context_guard_ready(
	ContextGuard *guard
){
	return !guard->warned && current_context() != guard->context;
}

static gboolean
context_guard_prepare(
	GSource *source,
	gint    *timeout
){
	*timeout = -1;
	return context_guard_ready((ContextGuard *)source);
}

static gboolean
context_guard_check(
	GSource *source
){
	return context_guard_ready((ContextGuard *)source);
}

static gboolean
context_guard_dispatch(
	GSource    *source,
	GSourceFunc callback,
	gpointer    user_data
){
	ContextGuard *guard;

	guard = (ContextGuard *)source;
	guard->warned = TRUE;
	g_warning("MatrixHttp: main context %p, with requests in flight, was iterated while %p was "
	          "thread-default; libsoup does not move them so, and they wait until the session's queue "
	          "next runs with the context thread-default.  Keep the context pushed "
	          "(g_main_context_push_thread_default()) while iterating it: g_main_loop_run() does not",
	          (gpointer)guard->context, (gpointer)current_context());
	return G_SOURCE_CONTINUE;
}

static GSourceFuncs context_guard_funcs = {
	context_guard_prepare,
	context_guard_check,
	context_guard_dispatch,
	NULL,
	NULL,
	NULL
};

/* A request was started: the guard watches while any is in flight. */
static void
request_started(
	MatrixHttp *self
){
	ContextGuard *guard;

	if (self->in_flight++ > 0)
		return;
	self->guard = g_source_new(&context_guard_funcs, sizeof(ContextGuard));
	guard = (ContextGuard *)self->guard;
	guard->context = self->context;
	g_source_set_static_name(self->guard, "MatrixHttp context guard");
	g_source_attach(self->guard, self->context);
}

/* A request's data was freed: the last one takes the guard away. */
static void
request_finished(
	MatrixHttp *self
){
	g_return_if_fail(self->in_flight > 0);
	if (--self->in_flight > 0)
		return;
	if (self->guard != NULL)
	{
		g_source_destroy(self->guard);
		g_clear_pointer(&self->guard, g_source_unref);
	}
}

/*
 * ensure_session:
 * The session, made on first use.  Called only after check_context(), so
 * libsoup records our context as the session's.
 */
static SoupSession *
ensure_session(
	MatrixHttp *self
){
	if (self->session == NULL)
		self->session = matrix_soup_session_new_internal(self->user_agent, self->resolver);
	return self->session;
}

/*
 * matrix_http_renew_connections_internal:
 * The next request opens a connection of its own instead of reusing one
 * that may be dead: after a sleep or on another network nothing tells that
 * a connection leads nowhere, and with HTTP/2 every request would share it.
 * Requests in flight keep the old session, which goes with the last of them.
 */
void
matrix_http_renew_connections_internal(
	MatrixHttp *self
){
	g_clear_object(&self->session);
}

/*
 * on_network_event:
 * A new connection: the kernel is to notice when it is dead.  Nobody tells
 * when a phone leaves the Wi-Fi or a router forgets the connection, and a
 * long-poll waits in silence, so its own limit came first (a minute or
 * more).  Now a connection that is silent for KEEPALIVE_IDLE_S is asked
 * for a sign of life, and one that has sent none for DEAD_AFTER_MS ends:
 * its requests fail at once and are made again on a new one.  A server
 * that is only slow answers these questions, its kernel does.  An attempt
 * to connect that nobody answers ends as soon (it took two minutes).
 */
static void
on_network_event(
	SoupMessage        *msg,
	GSocketClientEvent  event,
	GIOStream          *connection,
	gpointer            user_data
){
	GSocket *socket;

	(void)msg;
	(void)user_data;
	if (event != G_SOCKET_CLIENT_CONNECTING || !G_IS_SOCKET_CONNECTION(connection))
		return;
	socket = g_socket_connection_get_socket(G_SOCKET_CONNECTION(connection));
	if (g_socket_get_family(socket) != G_SOCKET_FAMILY_IPV4 && g_socket_get_family(socket) != G_SOCKET_FAMILY_IPV6)
		return;
	/* a system that lacks one of them has the limits of the requests */
	g_socket_set_keepalive(socket, TRUE);
#ifdef TCP_KEEPIDLE
	g_socket_set_option(socket, IPPROTO_TCP, TCP_KEEPIDLE, KEEPALIVE_IDLE_S, NULL);
#elif defined(TCP_KEEPALIVE)
	g_socket_set_option(socket, IPPROTO_TCP, TCP_KEEPALIVE, KEEPALIVE_IDLE_S, NULL);
#endif
#ifdef TCP_KEEPINTVL
	g_socket_set_option(socket, IPPROTO_TCP, TCP_KEEPINTVL, KEEPALIVE_EVERY_S, NULL);
#endif
#ifdef TCP_KEEPCNT
	g_socket_set_option(socket, IPPROTO_TCP, TCP_KEEPCNT, KEEPALIVE_PROBES, NULL);
#endif
#ifdef TCP_SYNCNT
	g_socket_set_option(socket, IPPROTO_TCP, TCP_SYNCNT, CONNECT_REPEATS, NULL);
#endif
#ifdef TCP_USER_TIMEOUT
	/* also for what was sent and nobody confirms */
	g_socket_set_option(socket, IPPROTO_TCP, TCP_USER_TIMEOUT, DEAD_AFTER_MS, NULL);
#endif
}

/*
 * start_attempt:
 * Sends one attempt of the request.  Reached from send_common(), from a
 * rate-limit retry timer and from the end of a token refresh; every one
 * checks that our context is thread-default (check_context()).  A refused
 * attempt completes the task with the error, delivered on our context.
 */
static void
start_attempt(
	GTask *task
){
	RequestData *data;
	SoupMessageHeaders *headers;
	GError *error;

	data = g_task_get_task_data(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	error = NULL;
	if (!check_context(data->self, &error))
	{
		return_http_error(task, error);
		return;
	}

	/* What the last attempt got is not this one's result: an attempt
	 * that fails without an answer reports status 0. */
	data->status = 0;

	/* A retry may start long after the request was made: it carries the
	 * token of now, not one that a refresh replaced meanwhile. */
	if (data->session_token && data->token != NULL && data->self->access_token != NULL && !token_is_current(data))
	{
		g_clear_pointer(&data->token, matrix_secure_free_string);
		data->token = g_strdup(data->self->access_token);
	}

	g_clear_object(&data->msg);
	data->msg = soup_message_new_from_uri(data->method, data->uri);
	if (data->msg == NULL)
	{
		return_http_error(task, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                                            "Cannot build an HTTP request for this URL"));
		return;
	}
	/* libsoup must never follow a redirect on its own: see the file header. */
	soup_message_add_flags(data->msg, SOUP_MESSAGE_NO_REDIRECT);

	headers = soup_message_get_request_headers(data->msg);
	soup_message_headers_replace(headers, "Accept", data->raw ? "*/*" : "application/json");

	/* Credentials go to the homeserver origin and nowhere else. */
	if (data->token != NULL && data->redirects == 0 &&
	    uri_same_origin(data->uri, data->self->homeserver_uri))
	{
		gchar *value;

		value = g_strconcat("Bearer ", data->token, NULL);
		soup_message_headers_replace(headers, "Authorization", value);
		matrix_secure_free_string(value);
	}

	if (data->body != NULL)
		soup_message_set_request_body_from_bytes(data->msg, data->content_type, data->body);

	/* The deadline covers this attempt: connect, send, read. */
	request_data_clear_deadline(data);
	if (data->timeout_ms > 0)
	{
		data->deadline_source = g_timeout_source_new(data->timeout_ms);
		g_source_set_callback(data->deadline_source, on_deadline, task, NULL);
		g_source_attach(data->deadline_source, g_task_get_context(task));
	}
	g_signal_connect(data->msg, "network-event", G_CALLBACK(on_network_event), NULL);
	g_set_object(&data->session, ensure_session(data->self));
	soup_session_send_async(data->session, data->msg, G_PRIORITY_DEFAULT,
	                        data->op, on_sent, task);
}

/*
 * send_common:
 * The single place every request (JSON or raw) is set up and started.
 */
static void
send_common(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GBytes             *body,
	const gchar        *content_type,
	MatrixHttpFlags     flags,
	const gchar        *token_override,
	gboolean            raw,
	guint64             max_size,
	guint               timeout_ms,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	RequestData *data;
	GUri *uri;
	GError *error;
	const gchar *token;

	/* The task answers on the context that is thread-default when it is
	 * made, which must be ours; a caller elsewhere is refused (the
	 * refusal itself is delivered on the caller's context). */
	error = NULL;
	if (!check_context(self, &error))
	{
		g_task_report_error(self, callback, user_data, matrix_http_send_internal, error);
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_http_send_internal);

	data = g_new0(RequestData, 1);
	data->self = g_object_ref(self);
	request_started(self);
	data->method = g_ascii_strup(method, -1);
	data->flags = flags;
	data->raw = raw;
	data->max_size = max_size > 0 ? max_size : self->max_response_size;
	/* 0: the transport's timeout; MATRIX_HTTP_TIMEOUT_NONE: none. */
	if (timeout_ms == MATRIX_HTTP_TIMEOUT_NONE)
		data->timeout_ms = 0;
	else
		data->timeout_ms = timeout_ms > 0 ? timeout_ms : self->timeout * 1000;
	data->op = g_cancellable_new();
	if (cancellable != NULL)
	{
		data->outer = g_object_ref(cancellable);
		data->outer_handler = g_cancellable_connect(cancellable, G_CALLBACK(on_outer_cancelled),
		                                            g_object_ref(data->op), g_object_unref);
	}
	g_task_set_task_data(task, data, request_data_free);

	error = NULL;
	uri = parse_checked_url(url, self->allow_insecure_loopback, &error);
	if (uri == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	data->uri = uri;

	if (body != NULL)
	{
		data->body = g_bytes_ref(body);
		data->content_type = g_strdup(content_type != NULL ? content_type : "application/json");
	}

	/* Decide once whether this request may carry credentials. */
	token = token_override != NULL ? token_override : self->access_token;
	if (token != NULL && !(flags & (MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_FOLLOW_REDIRECT)) &&
	    uri_same_origin(uri, self->homeserver_uri))
	{
		data->token = g_strdup(token);
		data->session_token = token_override == NULL;
	}

	start_attempt(task);
}

/*
 * matrix_http_send_internal:
 * The entry point every public JSON request function funnels into.
 */
void
matrix_http_send_internal(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GBytes             *body,
	const gchar        *content_type,
	MatrixHttpFlags     flags,
	const gchar        *token_override,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	send_common(self, method, url, body, content_type, flags, token_override, FALSE, 0, 0,
	            cancellable, callback, user_data);
}

/*
 * matrix_http_send_raw_internal:
 * Like matrix_http_send_internal() but a successful response body is
 * returned as bytes (finish with matrix_http_raw_finish()).  @max_size
 * caps the body (0: the object's max-response-size).  Error responses
 * are still parsed as Matrix JSON errors.
 */
void
matrix_http_send_raw_internal(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GBytes             *body,
	const gchar        *content_type,
	MatrixHttpFlags     flags,
	guint64             max_size,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	send_common(self, method, url, body, content_type, flags, NULL, TRUE, max_size, 0,
	            cancellable, callback, user_data);
}

/*
 * matrix_http_raw_finish:
 * Completes matrix_http_send_raw_internal().  @content_type receives the
 * response Content-Type (or NULL).
 */
GBytes *
matrix_http_raw_finish(
	MatrixHttp   *self,
	GAsyncResult *result,
	guint        *status,
	gchar       **content_type,
	GError      **error
){
	RequestData *data;

	g_return_val_if_fail(MATRIX_IS_HTTP(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);

	data = g_task_get_task_data(G_TASK(result));
	if (status != NULL)
		*status = data != NULL ? data->status : 0;
	if (content_type != NULL)
		*content_type = data != NULL ? g_strdup(data->response_content_type) : NULL;
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_http_request_async:
 * @self: a #MatrixHttp
 * @method: the HTTP method, e.g. `GET`
 * @path: the request path on the homeserver, starting with `/`; every
 *   variable segment must be escaped with matrix_http_escape_path_segment()
 * @query: (nullable) (element-type utf8 utf8): query parameters (raw,
 *   encoded here)
 * @body: (nullable): a JSON request body
 * @flags: #MatrixHttpFlags
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the request completes
 * @user_data: data for @callback
 *
 * Sends a client-server API request to the homeserver.  The access token
 * (if any, and unless %MATRIX_HTTP_FLAG_NO_AUTH) is attached.  Complete
 * with matrix_http_request_finish().
 */
void
matrix_http_request_async(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonNode           *body,
	MatrixHttpFlags     flags,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *url = NULL;
	g_autoptr(GBytes) bytes = NULL;
	GError *error;

	g_return_if_fail(MATRIX_IS_HTTP(self));
	g_return_if_fail(method != NULL);

	error = NULL;
	url = matrix_http_build_url(self, path, query, &error);
	if (url == NULL)
	{
		g_task_report_error(self, callback, user_data, matrix_http_send_internal, error);
		return;
	}
	if (body != NULL)
		bytes = matrix_json_to_secure_bytes(body);
	matrix_http_send_internal(self, method, url, bytes, "application/json", flags, NULL,
	                          cancellable, callback, user_data);
}

/**
 * matrix_http_request_url_async:
 * @self: a #MatrixHttp
 * @method: the HTTP method
 * @url: an absolute URL (it must pass matrix_http_check_url() with this
 *   object's #MatrixHttp:allow-insecure-loopback)
 * @form: (nullable) (element-type utf8 utf8): fields sent as an
 *   `application/x-www-form-urlencoded` body (OAuth endpoints)
 * @body: (nullable): a JSON body; ignored when @form is given
 * @flags: #MatrixHttpFlags
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the request completes
 * @user_data: data for @callback
 *
 * Sends a request to an absolute URL, such as a `.well-known` document or
 * an OAuth 2.0 endpoint.  The access token is attached only if @url is on
 * the homeserver's origin.  Complete with matrix_http_request_finish().
 */
void
matrix_http_request_url_async(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GHashTable         *form,
	JsonNode           *body,
	MatrixHttpFlags     flags,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GBytes) bytes = NULL;
	const gchar *content_type;

	g_return_if_fail(MATRIX_IS_HTTP(self));
	g_return_if_fail(method != NULL);

	content_type = "application/json";
	if (form != NULL)
	{
		gchar *encoded;

		encoded = encode_params(form);
		bytes = matrix_secure_bytes_new_take(encoded, strlen(encoded));
		content_type = "application/x-www-form-urlencoded";
	}
	else if (body != NULL)
		bytes = matrix_json_to_secure_bytes(body);

	matrix_http_send_internal(self, method, url, bytes, content_type, flags, NULL,
	                          cancellable, callback, user_data);
}

/**
 * matrix_http_request_finish:
 * @self: a #MatrixHttp
 * @result: the #GAsyncResult
 * @status: (out) (optional): the final HTTP status, or 0 if no response
 *   arrived
 * @error: return location for a #GError
 *
 * Finishes a request.  Errors: %MATRIX_SERVER_ERROR (mapped from the
 * response's `errcode`, with the server's text sanitised), or
 * %MATRIX_ERROR_HTTP (transport failure, non-JSON error response,
 * redirect), %MATRIX_ERROR_PROTOCOL (a success response that is not a
 * JSON object), %MATRIX_ERROR_TOO_LARGE (body over the cap),
 * %MATRIX_ERROR_INVALID_ARGUMENT (URL refused by the transport policy),
 * or %G_IO_ERROR_CANCELLED.
 *
 * Returns: (transfer full) (nullable): the response body (a JSON object)
 */
JsonNode *
matrix_http_request_finish(
	MatrixHttp   *self,
	GAsyncResult *result,
	guint        *status,
	GError      **error
){
	RequestData *data;

	g_return_val_if_fail(MATRIX_IS_HTTP(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	data = g_task_get_task_data(G_TASK(result));
	if (status != NULL)
		*status = data != NULL ? data->status : 0;
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_http_request_url_finish:
 * @self: a #MatrixHttp
 * @result: the #GAsyncResult
 * @status: (out) (optional): the final HTTP status, or 0 if no response
 *   arrived
 * @error: return location for a #GError
 *
 * Finishes matrix_http_request_url_async(); identical to
 * matrix_http_request_finish().
 *
 * Returns: (transfer full) (nullable): the response body (a JSON object)
 */
JsonNode *
matrix_http_request_url_finish(
	MatrixHttp   *self,
	GAsyncResult *result,
	guint        *status,
	GError      **error
){
	return matrix_http_request_finish(self, result, status, error);
}

/*
 * matrix_http_request_with_timeout_internal:
 * matrix_http_request_async() with its own per-attempt limit
 * (@timeout_ms; MATRIX_HTTP_TIMEOUT_NONE for none) instead of the
 * transport's; the sync long-poll uses it.  Finish with
 * matrix_http_request_finish().
 */
void
matrix_http_request_with_timeout_internal(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonNode           *body,
	MatrixHttpFlags     flags,
	guint               timeout_ms,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *url = NULL;
	g_autoptr(GBytes) bytes = NULL;
	GError *error;

	error = NULL;
	url = matrix_http_build_url(self, path, query, &error);
	if (url == NULL)
	{
		g_task_report_error(self, callback, user_data, matrix_http_send_internal, error);
		return;
	}
	if (body != NULL)
		bytes = matrix_json_to_secure_bytes(body);
	send_common(self, method, url, bytes, "application/json", flags, NULL, FALSE, 0, timeout_ms,
	            cancellable, callback, user_data);
}
