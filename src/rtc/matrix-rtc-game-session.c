/* matrix-rtc-game-session.c - a multiplayer game's session over MatrixRTC
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * What a game sees: peers, a host, and channels.  Below it is a
 * MatrixRtcCall on a slot of the game's own (matrix-rtc-call-private.h),
 * which joins, keeps the connection and exchanges the keys, and the data
 * engine (matrix-rtc-data.c), which carries the messages.
 *
 *   - Who is a peer is the room's word: an active membership of the
 *     session, with our game and version.  Whether they can be reached is
 *     measured: every client pings the others once a second, and a peer
 *     "joined" when the first answer came.
 *   - The host is the oldest membership.  Everybody sees the same room
 *     state, so everybody finds the same host without asking.  It is a
 *     convention for games that need one of the players to decide things,
 *     not a safeguard: a member chooses what its membership says.
 *   - Threads: a session and its peers belong to the client's main context.
 *     A channel sends and pops from any thread, so that a game's loop needs
 *     no main context; it reaches the engine through @Link.
 */

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-call-private.h"
#include "rtc/matrix-rtc-participant-private.h"
#include "rtc/matrix-rtc-private.h"
#include "util/matrix-source.h"

#include <string.h>

G_STATIC_ASSERT(MATRIX_RTC_GAME_MAX_RELIABLE == MATRIX_RTC_DATA_MAX_RELIABLE);
G_STATIC_ASSERT(MATRIX_RTC_GAME_MAX_LOSSY == MATRIX_RTC_DATA_MAX_LOSSY);

#define PING_MS        (1000)
#define LOOK_MS        (250)
/* no answer to four pings in a row: not reached */
#define SILENT_US      (4500 * G_TIME_SPAN_MILLISECOND)

/* The way from a channel (on any thread) to the engine of the day. */
typedef struct
{
	gatomicrefcount  ref_count;
	GMutex           lock;
	MatrixRtcData   *data;         /* NULL while not joined */
} Link;

static Link *
link_ref(
	Link *link
){
	g_atomic_ref_count_inc(&link->ref_count);
	return link;
}

static void
link_unref(
	Link *link
){
	if (!g_atomic_ref_count_dec(&link->ref_count))
		return;
	g_clear_pointer(&link->data, matrix_rtc_data_unref);
	g_mutex_clear(&link->lock);
	g_free(link);
}

/* The engine (transfer full), or NULL. */
static MatrixRtcData *
link_get(
	Link *link
){
	MatrixRtcData *data;

	g_mutex_lock(&link->lock);
	data = link->data != NULL ? matrix_rtc_data_ref(link->data) : NULL;
	g_mutex_unlock(&link->lock);
	return data;
}

static void
link_set(
	Link          *link,
	MatrixRtcData *data
){
	MatrixRtcData *old;

	g_mutex_lock(&link->lock);
	old = link->data;
	link->data = data != NULL ? matrix_rtc_data_ref(data) : NULL;
	g_mutex_unlock(&link->lock);
	if (old != NULL)
		matrix_rtc_data_unref(old);
}

/* ── Messages ────────────────────────────────────────────────────────── */

G_DEFINE_BOXED_TYPE(MatrixRtcDataMessage, matrix_rtc_data_message, matrix_rtc_data_message_ref,
                    matrix_rtc_data_message_unref)

/**
 * matrix_rtc_data_message_ref:
 * @self: a #MatrixRtcDataMessage
 *
 * Returns: (transfer full): @self
 */
MatrixRtcDataMessage *
matrix_rtc_data_message_ref(
	MatrixRtcDataMessage *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_ref_count_inc(&self->ref_count);
	return self;
}

/**
 * matrix_rtc_data_message_unref:
 * @self: (transfer full): a #MatrixRtcDataMessage
 *
 * Drops a reference.
 */
void
matrix_rtc_data_message_unref(
	MatrixRtcDataMessage *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_ref_count_dec(&self->ref_count))
		return;
	g_free(self->sender);
	g_bytes_unref(self->payload);
	g_free(self);
}

/**
 * matrix_rtc_data_message_get_sender:
 * @self: a #MatrixRtcDataMessage
 *
 * Returns: (transfer none): the id of the peer who sent it
 *   (matrix_rtc_game_peer_get_id())
 */
const gchar *
matrix_rtc_data_message_get_sender(
	MatrixRtcDataMessage *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->sender;
}

/**
 * matrix_rtc_data_message_get_payload:
 * @self: a #MatrixRtcDataMessage
 *
 * Returns: (transfer none): what was sent.  It comes from another player's
 *   machine: check it like any input
 */
GBytes *
matrix_rtc_data_message_get_payload(
	MatrixRtcDataMessage *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->payload;
}

/**
 * matrix_rtc_data_message_get_sequence:
 * @self: a #MatrixRtcDataMessage
 *
 * The sender's count of messages, across all its channels of the same kind.
 * A later message has a higher number, so of two lossy ones that came out
 * of order the newer is told by it.
 *
 * Returns: the number
 */
guint64
matrix_rtc_data_message_get_sequence(
	MatrixRtcDataMessage *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->sequence;
}

/**
 * matrix_rtc_data_message_get_received_time:
 * @self: a #MatrixRtcDataMessage
 *
 * Returns: when it came, as g_get_monotonic_time() counts
 */
gint64
matrix_rtc_data_message_get_received_time(
	MatrixRtcDataMessage *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->received;
}

/**
 * matrix_rtc_data_message_is_reliable:
 * @self: a #MatrixRtcDataMessage
 *
 * Returns: whether it was sent on a reliable channel
 */
gboolean
matrix_rtc_data_message_is_reliable(
	MatrixRtcDataMessage *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->reliable;
}

/* ── Channels ────────────────────────────────────────────────────────── */

/**
 * MatrixRtcDataChannel:
 *
 * A named channel of a game session.  Everybody who opened a channel of
 * that name gets what is sent on it.
 *
 * On a reliable channel every message arrives, once and in the order it was
 * sent; on a lossy one each message is sent once, and may be lost, or
 * overtaken.  Positions and inputs are lossy; anything whose loss would
 * matter is reliable.
 *
 * matrix_rtc_data_channel_send() and matrix_rtc_data_channel_pop() may be
 * called from any thread.
 */
struct _MatrixRtcDataChannel
{
	GObject   parent_instance;

	gchar    *name;
	gboolean  reliable;
	Link     *link;
};

G_DEFINE_FINAL_TYPE(MatrixRtcDataChannel, matrix_rtc_data_channel, G_TYPE_OBJECT)

static guint signal_readable;

static void
matrix_rtc_data_channel_finalize(
	GObject *object
){
	MatrixRtcDataChannel *self;

	self = MATRIX_RTC_DATA_CHANNEL(object);
	g_free(self->name);
	link_unref(self->link);
	G_OBJECT_CLASS(matrix_rtc_data_channel_parent_class)->finalize(object);
}

static void
matrix_rtc_data_channel_class_init(
	MatrixRtcDataChannelClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_rtc_data_channel_finalize;

	/**
	 * MatrixRtcDataChannel::readable:
	 * @self: the channel
	 *
	 * Emitted on the client's main context when messages came to a channel
	 * that had none waiting.  Take them all (matrix_rtc_data_channel_pop()
	 * until it returns %NULL): more that come meanwhile are not announced.
	 * A game with a loop of its own ignores this and pops every frame.
	 */
	signal_readable = g_signal_new("readable", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL,
		G_TYPE_NONE, 0);
}

static void
matrix_rtc_data_channel_init(
	MatrixRtcDataChannel *self
){
}

/**
 * matrix_rtc_data_channel_get_name:
 * @self: a #MatrixRtcDataChannel
 *
 * Returns: (transfer none): the channel's name
 */
const gchar *
matrix_rtc_data_channel_get_name(
	MatrixRtcDataChannel *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_DATA_CHANNEL(self), NULL);
	return self->name;
}

/**
 * matrix_rtc_data_channel_is_reliable:
 * @self: a #MatrixRtcDataChannel
 *
 * Returns: whether what is sent on it arrives, in order
 */
gboolean
matrix_rtc_data_channel_is_reliable(
	MatrixRtcDataChannel *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_DATA_CHANNEL(self), FALSE);
	return self->reliable;
}

/**
 * matrix_rtc_data_channel_send:
 * @self: a #MatrixRtcDataChannel
 * @payload: the message: at most %MATRIX_RTC_GAME_MAX_RELIABLE or
 *   %MATRIX_RTC_GAME_MAX_LOSSY bytes
 * @peer_ids: (nullable) (array zero-terminated=1): who it is for, or %NULL
 *   for everybody
 * @error: return location for a #GError
 *
 * Queues a message; it never waits for the network.  It may be called from
 * any thread.
 *
 * Lossy messages that cannot be sent fast enough give way to newer ones, and
 * those sent while the connection is down are dropped.  Reliable ones wait
 * for the connection; when too many do, this fails with
 * %G_IO_ERROR_WOULD_BLOCK and the message was not taken.  What was on its
 * way when a connection broke may be lost even on a reliable channel:
 * #MatrixRtcGameSession::reconnected says when to compare notes.
 *
 * Returns: %TRUE when the message was taken; %FALSE with
 *   %G_IO_ERROR_NOT_CONNECTED outside of a session
 */
gboolean
matrix_rtc_data_channel_send(
	MatrixRtcDataChannel *self,
	GBytes               *payload,
	const gchar * const  *peer_ids,
	GError              **error
){
	g_autoptr(MatrixRtcData) data = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_DATA_CHANNEL(self), FALSE);
	g_return_val_if_fail(payload != NULL, FALSE);
	data = link_get(self->link);
	if (data == NULL)
	{
		g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED, "Not in the game session");
		return FALSE;
	}
	return matrix_rtc_data_send(data, self->reliable, self->name, peer_ids, payload, error);
}

/**
 * matrix_rtc_data_channel_pop:
 * @self: a #MatrixRtcDataChannel
 *
 * Takes the oldest message that came.  It may be called from any thread.
 *
 * Returns: (transfer full) (nullable): the message, or %NULL when none waits
 */
MatrixRtcDataMessage *
matrix_rtc_data_channel_pop(
	MatrixRtcDataChannel *self
){
	g_autoptr(MatrixRtcData) data = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_DATA_CHANNEL(self), NULL);
	data = link_get(self->link);
	return data != NULL ? matrix_rtc_data_pop(data, self->name) : NULL;
}

/* ── Peers ───────────────────────────────────────────────────────────── */

/**
 * MatrixRtcGamePeer:
 *
 * A player of a game session: a user on one device.  We are one ourselves
 * (matrix_rtc_game_peer_is_local()).
 */
struct _MatrixRtcGamePeer
{
	GObject   parent_instance;

	gchar    *id;
	gchar    *user_id;
	gchar    *device_id;
	gboolean  local;
	gboolean  announced;           /* ::peer-joined was emitted */
	gboolean  connected;
	gint64    rtt;                 /* us, or -1 */
	gint64    offset;              /* us */
	gdouble   loss;
	gint      quality;
};

enum
{
	PEER_PROP_0,
	PEER_PROP_CONNECTED,
	PEER_PROP_ROUND_TRIP_TIME,
	PEER_N_PROPS
};

static GParamSpec *peer_properties[PEER_N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixRtcGamePeer, matrix_rtc_game_peer, G_TYPE_OBJECT)

static void
matrix_rtc_game_peer_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcGamePeer *self;

	self = MATRIX_RTC_GAME_PEER(object);
	switch (prop_id)
	{
	case PEER_PROP_CONNECTED:
		g_value_set_boolean(value, self->connected);
		break;
	case PEER_PROP_ROUND_TRIP_TIME:
		g_value_set_int64(value, self->rtt);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_game_peer_finalize(
	GObject *object
){
	MatrixRtcGamePeer *self;

	self = MATRIX_RTC_GAME_PEER(object);
	g_free(self->id);
	g_free(self->user_id);
	g_free(self->device_id);
	G_OBJECT_CLASS(matrix_rtc_game_peer_parent_class)->finalize(object);
}

static void
matrix_rtc_game_peer_class_init(
	MatrixRtcGamePeerClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->get_property = matrix_rtc_game_peer_get_property;
	object_class->finalize = matrix_rtc_game_peer_finalize;

	/**
	 * MatrixRtcGamePeer:connected:
	 *
	 * Whether the peer answers.  It turns %FALSE a few seconds after the
	 * last answer; the peer leaves only when its membership ends.
	 */
	peer_properties[PEER_PROP_CONNECTED] = g_param_spec_boolean("connected", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcGamePeer:round-trip-time:
	 *
	 * How long the last message there and its answer took, in
	 * microseconds, or -1 while unknown.
	 */
	peer_properties[PEER_PROP_ROUND_TRIP_TIME] = g_param_spec_int64("round-trip-time", NULL, NULL, -1, G_MAXINT64, -1,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	g_object_class_install_properties(object_class, PEER_N_PROPS, peer_properties);
}

static void
matrix_rtc_game_peer_init(
	MatrixRtcGamePeer *self
){
	self->rtt = -1;
	self->quality = -1;
}

/**
 * matrix_rtc_game_peer_get_id:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: (transfer none): what names the peer in this session: the sender
 *   of its messages, and whom to send to
 */
const gchar *
matrix_rtc_game_peer_get_id(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), NULL);
	return self->id;
}

/**
 * matrix_rtc_game_peer_get_user_id:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: (transfer none): the Matrix user id
 */
const gchar *
matrix_rtc_game_peer_get_user_id(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), NULL);
	return self->user_id;
}

/**
 * matrix_rtc_game_peer_get_device_id:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: (transfer none) (nullable): the Matrix device id
 */
const gchar *
matrix_rtc_game_peer_get_device_id(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), NULL);
	return self->device_id;
}

/**
 * matrix_rtc_game_peer_is_local:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: whether this is us
 */
gboolean
matrix_rtc_game_peer_is_local(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), FALSE);
	return self->local;
}

/**
 * matrix_rtc_game_peer_is_connected:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: whether the peer answers now
 */
gboolean
matrix_rtc_game_peer_is_connected(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), FALSE);
	return self->connected;
}

/**
 * matrix_rtc_game_peer_get_round_trip_time:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: the last round trip in microseconds, or -1 while unknown
 */
gint64
matrix_rtc_game_peer_get_round_trip_time(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), -1);
	return self->rtt;
}

/**
 * matrix_rtc_game_peer_get_clock_offset:
 * @self: a #MatrixRtcGamePeer
 *
 * What to add to our g_get_monotonic_time() to get the peer's, from the
 * quickest of the last eight pings.  It is off by at most half that round
 * trip, more only if the two ways are not equally long.  It is 0 until the
 * peer answered.
 *
 * Returns: microseconds
 */
gint64
matrix_rtc_game_peer_get_clock_offset(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), 0);
	return self->offset;
}

/**
 * matrix_rtc_game_peer_get_loss:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: the share of the peer's lossy messages to everybody that did not
 *   arrive here, from 0 to 1
 */
gdouble
matrix_rtc_game_peer_get_loss(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), 0.0);
	return self->loss;
}

/**
 * matrix_rtc_game_peer_get_quality:
 * @self: a #MatrixRtcGamePeer
 *
 * Returns: what the server thinks of the peer's connection: 0 poor, 1 good,
 *   2 excellent, 3 lost, or -1 while it said nothing
 */
gint
matrix_rtc_game_peer_get_quality(
	MatrixRtcGamePeer *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_PEER(self), -1);
	return self->quality;
}

/* ── The session ─────────────────────────────────────────────────────── */

/**
 * MatrixRtcGameSession:
 *
 * One running game in a room, that several players' devices join.  It is a
 * MatrixRTC session of its own: beside a call in the same room, and beside
 * other games, without being seen by either.
 *
 * In an encrypted room the messages are end-to-end encrypted with keys that
 * only the session's members get, and what is not is refused.
 */
struct _MatrixRtcGameSession
{
	GObject               parent_instance;

	MatrixRtcSession     *session;
	MatrixRtcCall        *call;
	MatrixRtcGameDetails *details;
	gchar                *session_id;
	Link                 *link;
	GHashTable           *channels;       /* name -> MatrixRtcDataChannel */
	GListStore           *peers;
	gchar                *host;           /* a peer's id */
	GError               *error;          /* why we left, when the call has none */
	MatrixRtcCallState    state;
	gboolean              checked;        /* our place in the session, after joining */
	guint                 look_source;
	GWeakRef              self_ref;       /* for the receiving threads */
};

enum
{
	PROP_0,
	PROP_STATE,
	PROP_HOST,
	N_PROPS
};

enum
{
	SIGNAL_PEER_JOINED,
	SIGNAL_PEER_LEFT,
	SIGNAL_HOST_CHANGED,
	SIGNAL_RECONNECTED,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcGameSession, matrix_rtc_game_session, G_TYPE_OBJECT)

static void
matrix_rtc_game_session_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcGameSession *self;

	self = MATRIX_RTC_GAME_SESSION(object);
	switch (prop_id)
	{
	case PROP_STATE:
		g_value_set_enum(value, self->state);
		break;
	case PROP_HOST:
		g_value_take_object(value, matrix_rtc_game_session_get_host(self));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_game_session_dispose(
	GObject *object
){
	MatrixRtcGameSession *self;
	MatrixRtcData *data;

	self = MATRIX_RTC_GAME_SESSION(object);
	g_clear_handle_id(&self->look_source, matrix_source_remove);
	if (self->call != NULL)
	{
		g_signal_handlers_disconnect_by_data(self->call, self);
		matrix_rtc_call_set_data_func_internal(self->call, NULL, NULL);
		data = matrix_rtc_call_get_data_internal(self->call);
		if (data != NULL)
			matrix_rtc_data_set_notify(data, NULL, NULL);
		/* nobody plays any more: the others need not wait for the
		 * membership to expire */
		if (matrix_rtc_session_is_joined(self->session))
			matrix_rtc_call_leave_async(self->call, NULL, NULL, NULL);
	}
	if (self->session != NULL)
		g_signal_handlers_disconnect_by_data(self->session, self);
	link_set(self->link, NULL);
	g_clear_object(&self->call);
	g_clear_object(&self->session);
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_rtc_game_session_parent_class)->dispose(object);
}

static void
matrix_rtc_game_session_finalize(
	GObject *object
){
	MatrixRtcGameSession *self;

	self = MATRIX_RTC_GAME_SESSION(object);
	g_clear_pointer(&self->details, matrix_rtc_game_details_free);
	g_free(self->session_id);
	g_free(self->host);
	g_clear_error(&self->error);
	g_hash_table_unref(self->channels);
	g_object_unref(self->peers);
	link_unref(self->link);
	g_weak_ref_clear(&self->self_ref);
	G_OBJECT_CLASS(matrix_rtc_game_session_parent_class)->finalize(object);
}

static void
matrix_rtc_game_session_class_init(
	MatrixRtcGameSessionClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->get_property = matrix_rtc_game_session_get_property;
	object_class->dispose = matrix_rtc_game_session_dispose;
	object_class->finalize = matrix_rtc_game_session_finalize;

	/**
	 * MatrixRtcGameSession:state:
	 *
	 * Where our connection stands.
	 */
	properties[PROP_STATE] = g_param_spec_enum("state", NULL, NULL, MATRIX_RTC_TYPE_CALL_STATE,
		MATRIX_RTC_CALL_STATE_IDLE, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcGameSession:host:
	 *
	 * The peer that has been in the session the longest, or %NULL outside
	 * of one.
	 */
	properties[PROP_HOST] = g_param_spec_object("host", NULL, NULL, MATRIX_RTC_TYPE_GAME_PEER,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixRtcGameSession::peer-joined:
	 * @self: the session
	 * @peer: who
	 *
	 * Emitted once per peer, when it can be reached: a message sent to it
	 * from here on arrives.
	 */
	signals[SIGNAL_PEER_JOINED] = g_signal_new("peer-joined", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
		NULL, NULL, G_TYPE_NONE, 1, MATRIX_RTC_TYPE_GAME_PEER);
	/**
	 * MatrixRtcGameSession::peer-left:
	 * @self: the session
	 * @peer: who
	 *
	 * Emitted when a peer that had joined left the session, or its
	 * membership ran out.
	 */
	signals[SIGNAL_PEER_LEFT] = g_signal_new("peer-left", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
		NULL, NULL, G_TYPE_NONE, 1, MATRIX_RTC_TYPE_GAME_PEER);
	/**
	 * MatrixRtcGameSession::host-changed:
	 * @self: the session
	 * @host: (nullable): the new host
	 *
	 * Emitted when the host left and the next oldest member took its place.
	 */
	signals[SIGNAL_HOST_CHANGED] = g_signal_new("host-changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
		NULL, NULL, G_TYPE_NONE, 1, MATRIX_RTC_TYPE_GAME_PEER);
	/**
	 * MatrixRtcGameSession::reconnected:
	 * @self: the session
	 *
	 * Emitted when a lost connection is back.  Messages that were on their
	 * way when it broke may be lost, on reliable channels too: exchange the
	 * state of the game.
	 */
	signals[SIGNAL_RECONNECTED] = g_signal_new("reconnected", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
		NULL, NULL, G_TYPE_NONE, 0);
}

static void
matrix_rtc_game_session_init(
	MatrixRtcGameSession *self
){
	matrix_context_capture(G_OBJECT(self));
	g_weak_ref_init(&self->self_ref, self);
	self->link = g_new0(Link, 1);
	g_atomic_ref_count_init(&self->link->ref_count);
	g_mutex_init(&self->link->lock);
	self->channels = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, g_object_unref);
	self->peers = g_list_store_new(MATRIX_RTC_TYPE_GAME_PEER);
}

/* ── What came ───────────────────────────────────────────────────────── */

typedef struct
{
	MatrixRtcGameSession *self;    /* ref */
	gchar                *topic;
} Readable;

static void
readable_free(
	gpointer data
){
	Readable *readable;

	readable = data;
	g_object_unref(readable->self);
	g_free(readable->topic);
	g_free(readable);
}

static gboolean
on_readable_idle(
	gpointer data
){
	Readable *readable;
	g_autoptr(MatrixRtcDataChannel) channel = NULL;

	readable = data;
	g_set_object(&channel, g_hash_table_lookup(readable->self->channels, readable->topic));
	if (channel != NULL)
		g_signal_emit(channel, signal_readable, 0);
	return G_SOURCE_REMOVE;
}

/* A receiving thread. */
static void
on_data_notify(
	const gchar *topic,
	gpointer     user_data
){
	MatrixRtcGameSession *self;
	Readable *readable;

	/* NULL while it is being disposed of */
	self = g_weak_ref_get(user_data);
	if (self == NULL)
		return;
	readable = g_new0(Readable, 1);
	readable->self = self;
	readable->topic = g_strdup(topic);
	matrix_idle_add_full(matrix_context_of(G_OBJECT(self)), G_PRIORITY_DEFAULT, on_readable_idle, readable, readable_free);
}

/* The call made an engine: it is ours from its first packet on. */
static void
on_new_data(
	MatrixRtcData *data,
	gpointer       user_data
){
	MatrixRtcGameSession *self;
	GHashTableIter iter;
	gpointer name;

	self = user_data;
	g_hash_table_iter_init(&iter, self->channels);
	while (g_hash_table_iter_next(&iter, &name, NULL))
		matrix_rtc_data_open(data, name);
	matrix_rtc_data_set_notify(data, on_data_notify, &self->self_ref);
	matrix_rtc_data_set_ping(data, PING_MS);
	link_set(self->link, data);
}

/* ── Peers and host ──────────────────────────────────────────────────── */

static gboolean
is_in(
	MatrixRtcGameSession *self
){
	return self->state == MATRIX_RTC_CALL_STATE_CONNECTING || self->state == MATRIX_RTC_CALL_STATE_CONNECTED ||
	       self->state == MATRIX_RTC_CALL_STATE_RECONNECTING;
}

/* The members who play what we play (transfer container and full), oldest
 * first; at most as many as can. */
static GPtrArray *
players(
	MatrixRtcGameSession *self
){
	GPtrArray *found;
	GListModel *memberships;
	guint i;
	guint n;

	found = g_ptr_array_new_with_free_func(g_object_unref);
	memberships = matrix_rtc_session_get_memberships(self->session);
	n = g_list_model_get_n_items(memberships);
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) m = NULL;
		const MatrixRtcGameDetails *details;

		m = g_list_model_get_item(memberships, i);
		details = matrix_rtc_membership_get_game_details_internal(m);
		if (details != NULL && strcmp(details->game, self->details->game) == 0 &&
		    strcmp(details->version, self->details->version) == 0 &&
		    matrix_rtc_membership_get_livekit_identity(m) != NULL)
			g_ptr_array_add(found, g_steal_pointer(&m));
	}
	return found;
}

/* The position of @id among the peers, or -1. */
static gint
find_position(
	MatrixRtcGameSession *self,
	const gchar          *id
){
	guint i;
	guint n;

	n = g_list_model_get_n_items(G_LIST_MODEL(self->peers));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcGamePeer) peer = NULL;

		peer = g_list_model_get_item(G_LIST_MODEL(self->peers), i);
		if (strcmp(peer->id, id) == 0)
			return (gint)i;
	}
	return -1;
}

static void
remove_peer(
	MatrixRtcGameSession *self,
	guint                 position
){
	g_autoptr(MatrixRtcGamePeer) peer = NULL;

	peer = g_list_model_get_item(G_LIST_MODEL(self->peers), position);
	g_list_store_remove(self->peers, position);
	if (peer->connected)
	{
		peer->connected = FALSE;
		g_object_notify_by_pspec(G_OBJECT(peer), peer_properties[PEER_PROP_CONNECTED]);
	}
	if (peer->announced && !peer->local)
		g_signal_emit(self, signals[SIGNAL_PEER_LEFT], 0, peer);
}

static void
set_host(
	MatrixRtcGameSession *self,
	const gchar          *id
){
	g_autoptr(MatrixRtcGamePeer) host = NULL;
	gboolean first;

	if (g_strcmp0(self->host, id) == 0)
		return;
	first = self->host == NULL;
	g_free(self->host);
	self->host = g_strdup(id);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_HOST]);
	/* nothing changed for a game that has only just begun, or ended */
	if (first || id == NULL)
		return;
	host = matrix_rtc_game_session_get_host(self);
	g_signal_emit(self, signals[SIGNAL_HOST_CHANGED], 0, host);
}

/*
 * update_peers:
 *
 * Makes the peers what the memberships say.  Handlers of what is emitted
 * here may leave the session, which empties the list: everything is looked
 * at anew after each of them.
 */
static void
update_peers(
	MatrixRtcGameSession *self
){
	g_autoptr(MatrixRtcGameSession) keep = NULL;
	g_autoptr(GPtrArray) members = NULL;
	const gchar *own;
	gint i;
	guint k;

	keep = g_object_ref(self);
	own = matrix_rtc_session_get_own_livekit_identity(self->session);
	if (!is_in(self) || own == NULL)
		return;
	members = players(self);

	/* Two who joined at the same moment may both have seen the last free
	 * place: the later one of them goes.  Asked once, when our own
	 * membership comes back from the server. */
	for (k = 0; !self->checked && k < members->len; k++)
		if (matrix_rtc_membership_has_livekit_identity(g_ptr_array_index(members, k), own))
		{
			self->checked = TRUE;
			if (self->details->max_players > 0 && k >= self->details->max_players)
			{
				g_clear_error(&self->error);
				self->error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED, "The game session is full");
				matrix_rtc_call_leave_async(self->call, NULL, NULL, NULL);
				return;
			}
		}
	if (self->details->max_players > 0 && members->len > self->details->max_players)
		g_ptr_array_set_size(members, (gint)self->details->max_players);

	for (i = (gint)g_list_model_get_n_items(G_LIST_MODEL(self->peers)) - 1; i >= 0; i--)
	{
		g_autoptr(MatrixRtcGamePeer) peer = NULL;
		gboolean stays;

		peer = g_list_model_get_item(G_LIST_MODEL(self->peers), (guint)i);
		if (peer == NULL)
			continue;
		stays = FALSE;
		for (k = 0; !stays && k < members->len; k++)
			stays = matrix_rtc_membership_has_livekit_identity(g_ptr_array_index(members, k), peer->id);
		/* our own membership may be on its way back still */
		if (!stays && !peer->local)
			remove_peer(self, (guint)i);
	}
	if (!is_in(self))
		return;
	for (k = 0; k < members->len; k++)
	{
		MatrixRtcMembership *m;
		const gchar *id;
		g_autoptr(MatrixRtcGamePeer) peer = NULL;

		m = g_ptr_array_index(members, k);
		id = matrix_rtc_membership_get_livekit_identity(m);
		if (find_position(self, id) >= 0)
			continue;
		peer = g_object_new(MATRIX_RTC_TYPE_GAME_PEER, NULL);
		peer->id = g_strdup(id);
		peer->user_id = g_strdup(matrix_rtc_membership_get_user_id(m));
		peer->device_id = g_strdup(matrix_rtc_membership_get_device_id(m));
		peer->local = strcmp(id, own) == 0;
		peer->connected = peer->local && self->state == MATRIX_RTC_CALL_STATE_CONNECTED;
		peer->rtt = peer->local ? 0 : -1;
		g_list_store_append(self->peers, peer);
	}
	if (members->len > 0)
		set_host(self, matrix_rtc_membership_get_livekit_identity(g_ptr_array_index(members, 0)));
}

/* What the pings found out, for one peer.  TRUE: it can be reached now, for
 * the first time. */
static gboolean
look_at(
	MatrixRtcGameSession *self,
	MatrixRtcData        *data,
	MatrixRtcGamePeer    *peer,
	gint64                now
){
	MatrixRtcDataPeer way;
	GListModel *participants;
	gboolean connected;
	guint i;
	guint n;

	if (peer->local)
		connected = self->state == MATRIX_RTC_CALL_STATE_CONNECTED;
	else if (!matrix_rtc_data_get_peer(data, peer->id, &way))
		connected = FALSE;
	else
	{
		connected = way.last_pong > 0 && now - way.last_pong < SILENT_US;
		peer->offset = way.offset;
		peer->loss = way.loss;
		if (peer->rtt != way.rtt)
		{
			peer->rtt = way.rtt;
			g_object_notify_by_pspec(G_OBJECT(peer), peer_properties[PEER_PROP_ROUND_TRIP_TIME]);
		}
	}
	participants = matrix_rtc_call_get_participants(self->call);
	n = g_list_model_get_n_items(participants);
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(participants, i);
		if (g_strcmp0(matrix_rtc_participant_get_identity(p), peer->id) == 0)
			peer->quality = matrix_rtc_participant_get_quality_internal(p);
	}
	if (peer->connected != connected)
	{
		peer->connected = connected;
		g_object_notify_by_pspec(G_OBJECT(peer), peer_properties[PEER_PROP_CONNECTED]);
	}
	if (!connected || peer->announced)
		return FALSE;
	peer->announced = TRUE;
	return !peer->local;
}

static gboolean
on_look(
	gpointer user_data
){
	g_autoptr(MatrixRtcGameSession) self = NULL;
	g_autoptr(MatrixRtcData) data = NULL;
	g_autoptr(GPtrArray) peers = NULL;
	gint64 now;
	guint i;
	guint n;

	self = g_object_ref(user_data);
	data = link_get(self->link);
	if (data == NULL)
		return G_SOURCE_CONTINUE;
	/* a copy: a handler may leave, or a peer may go, meanwhile */
	peers = g_ptr_array_new_with_free_func(g_object_unref);
	n = g_list_model_get_n_items(G_LIST_MODEL(self->peers));
	for (i = 0; i < n; i++)
		g_ptr_array_add(peers, g_list_model_get_item(G_LIST_MODEL(self->peers), i));
	now = g_get_monotonic_time();
	for (i = 0; i < peers->len; i++)
	{
		MatrixRtcGamePeer *peer;

		peer = g_ptr_array_index(peers, i);
		if (find_position(self, peer->id) >= 0 && look_at(self, data, peer, now))
			g_signal_emit(self, signals[SIGNAL_PEER_JOINED], 0, peer);
	}
	/* a handler may have removed the source and we answer for it */
	return self->look_source != 0 ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

static void
on_memberships_changed(
	MatrixRtcSession *session,
	gpointer          user_data
){
	update_peers(user_data);
}

static void
on_call_state(
	MatrixRtcCall *call,
	GParamSpec    *pspec,
	gpointer       user_data
){
	g_autoptr(MatrixRtcGameSession) self = NULL;
	MatrixRtcCallState before;

	self = g_object_ref(user_data);
	before = self->state;
	self->state = matrix_rtc_call_get_state(call);
	/* we left because of something the call knows nothing of */
	if (self->state == MATRIX_RTC_CALL_STATE_ENDED && self->error != NULL)
		self->state = MATRIX_RTC_CALL_STATE_FAILED;
	if (is_in(self))
	{
		if (self->look_source == 0)
			self->look_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), LOOK_MS, on_look, self);
		update_peers(self);
	}
	else
	{
		g_clear_handle_id(&self->look_source, matrix_source_remove);
		link_set(self->link, NULL);
		/* everybody is gone for us; nobody "left" */
		g_list_store_remove_all(self->peers);
		set_host(self, NULL);
	}
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_STATE]);
	if (before == MATRIX_RTC_CALL_STATE_RECONNECTING && self->state == MATRIX_RTC_CALL_STATE_CONNECTED)
		g_signal_emit(self, signals[SIGNAL_RECONNECTED], 0);
}

/* ── Public ──────────────────────────────────────────────────────────── */

/**
 * matrix_rtc_game_session_new:
 * @client: a logged-in #MatrixClient
 * @room: the room to play in
 * @machine: (nullable): the client's #MatrixCryptoMachine; required in an
 *   encrypted room
 * @session_id: (nullable): the id of the session to join
 *   (matrix_rtc_game_info_get_session_id()), or %NULL to begin a new one
 * @game: the game's id, in reverse-domain form (`org.example.chess`)
 * @version: the version of the game's protocol: who has another one is not
 *   a peer
 * @max_players: how many can play, or 0 for no limit
 * @voice: whether the players also talk: with a microphone and a speaker,
 *   through matrix_rtc_game_session_get_call()
 * @error: return location for a #GError
 *
 * Makes a session; matrix_rtc_game_session_join_async() joins it.  Without
 * @voice no sound device is touched.
 *
 * Returns: (transfer full) (nullable): the session, or %NULL with
 *   %MATRIX_ERROR_INVALID_ARGUMENT when an id or the version is not
 *   printable text without spaces of at most %MATRIX_RTC_GAME_MAX_ID_LEN bytes
 */
MatrixRtcGameSession *
matrix_rtc_game_session_new(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine,
	const gchar         *session_id,
	const gchar         *game,
	const gchar         *version,
	guint                max_players,
	gboolean             voice,
	GError             **error
){
	MatrixRtcGameSession *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	g_return_val_if_fail(MATRIX_IS_ROOM(room), NULL);
	g_return_val_if_fail(game != NULL, NULL);
	g_return_val_if_fail(version != NULL, NULL);
	if (!matrix_rtc_game_id_is_valid(game) || !matrix_rtc_game_id_is_valid(version) ||
	    (session_id != NULL && !matrix_rtc_game_session_id_is_valid(session_id)))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Not a valid game id, game version or game session id");
		return NULL;
	}
	self = g_object_new(MATRIX_RTC_TYPE_GAME_SESSION, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->session_id = session_id != NULL ? g_strdup(session_id) : matrix_rtc_random_hex(8);
	self->details = matrix_rtc_game_details_new(game, version, max_players);
	self->session = matrix_rtc_session_new_for_game_internal(client, room, machine, self->session_id, self->details);
	self->call = matrix_rtc_call_new_for_game_internal(self->session, machine, voice);
	matrix_rtc_call_set_data_func_internal(self->call, on_new_data, self);
	g_signal_connect(self->call, "notify::state", G_CALLBACK(on_call_state), self);
	g_signal_connect(self->session, "memberships-changed", G_CALLBACK(on_memberships_changed), self);
	return self;
}

/**
 * matrix_rtc_game_session_get_session_id:
 * @self: a #MatrixRtcGameSession
 *
 * Returns: (transfer none): the session's id
 */
const gchar *
matrix_rtc_game_session_get_session_id(
	MatrixRtcGameSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	return self->session_id;
}

/**
 * matrix_rtc_game_session_get_state:
 * @self: a #MatrixRtcGameSession
 *
 * Returns: where our connection stands
 */
MatrixRtcCallState
matrix_rtc_game_session_get_state(
	MatrixRtcGameSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), MATRIX_RTC_CALL_STATE_FAILED);
	return self->state;
}

/**
 * matrix_rtc_game_session_get_error:
 * @self: a #MatrixRtcGameSession
 *
 * Returns: (transfer none) (nullable): why the state is
 *   %MATRIX_RTC_CALL_STATE_FAILED
 */
const GError *
matrix_rtc_game_session_get_error(
	MatrixRtcGameSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	return self->error != NULL ? self->error : matrix_rtc_call_get_error(self->call);
}

/**
 * matrix_rtc_game_session_get_call:
 * @self: a #MatrixRtcGameSession
 *
 * The connection below the session: for its settings
 * (matrix_rtc_call_set_allow_direct_media(),
 * matrix_rtc_call_set_allow_unencrypted(), the key exchange's device trust)
 * and, with voice, for the microphone, who speaks and where sound goes.
 * Join and leave through the session.
 *
 * Returns: (transfer none): the call
 */
MatrixRtcCall *
matrix_rtc_game_session_get_call(
	MatrixRtcGameSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	return self->call;
}

static void
on_call_joined(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixRtcGameSession *self;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	if (matrix_rtc_call_join_finish(MATRIX_RTC_CALL(source), result, &error))
		g_task_return_boolean(task, TRUE);
	else if (self->error != NULL)
	{
		g_error_free(error);
		g_task_return_error(task, g_error_copy(self->error));
	}
	else
		g_task_return_error(task, error);
}

/**
 * matrix_rtc_game_session_join_async:
 * @self: a #MatrixRtcGameSession
 * @cancellable: (nullable): a #GCancellable
 * @callback: called once connected (or failed)
 * @user_data: data for @callback
 *
 * Joins the session, or begins it when nobody is in it.  It fails like
 * matrix_rtc_call_join_async(), and with %MATRIX_ERROR_NOT_SUPPORTED when
 * the session's players have another game or version, the homeserver's
 * MatrixRTC service cannot give tokens for a game, or GStreamer's SCTP
 * plugin is missing; with %MATRIX_ERROR_FAILED when the session is full.
 */
void
matrix_rtc_game_session_join_async(
	MatrixRtcGameSession *self,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
){
	g_autoptr(GPtrArray) members = NULL;
	GTask *task;

	g_return_if_fail(MATRIX_RTC_IS_GAME_SESSION(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_game_session_join_async);
	if (!is_in(self))
	{
		g_clear_error(&self->error);
		self->checked = FALSE;
		members = players(self);
		if (members->len == 0 && g_list_model_get_n_items(matrix_rtc_session_get_memberships(self->session)) > 0)
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
			                        "The game session is of another game, or of another version of it");
			g_object_unref(task);
			return;
		}
		if (self->details->max_players > 0 && members->len >= self->details->max_players)
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_FAILED, "The game session is full");
			g_object_unref(task);
			return;
		}
	}
	matrix_rtc_call_join_async(self->call, MATRIX_RTC_CALL_INTENT_AUDIO, cancellable, on_call_joined, task);
}

/**
 * matrix_rtc_game_session_join_finish:
 * @self: a #MatrixRtcGameSession
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE once connected
 */
gboolean
matrix_rtc_game_session_join_finish(
	MatrixRtcGameSession *self,
	GAsyncResult         *result,
	GError              **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_call_left(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	if (matrix_rtc_call_leave_finish(MATRIX_RTC_CALL(source), result, &error))
		g_task_return_boolean(task, TRUE);
	else
		g_task_return_error(task, error);
}

/**
 * matrix_rtc_game_session_leave_async:
 * @self: a #MatrixRtcGameSession
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Leaves the session.  Messages that wait to be sent, and those that came
 * and were not popped, are forgotten.
 */
void
matrix_rtc_game_session_leave_async(
	MatrixRtcGameSession *self,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_RTC_IS_GAME_SESSION(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_game_session_leave_async);
	matrix_rtc_call_leave_async(self->call, cancellable, on_call_left, task);
}

/**
 * matrix_rtc_game_session_leave_finish:
 * @self: a #MatrixRtcGameSession
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the leave was published
 */
gboolean
matrix_rtc_game_session_leave_finish(
	MatrixRtcGameSession *self,
	GAsyncResult         *result,
	GError              **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_rtc_game_session_invite:
 * @self: a joined #MatrixRtcGameSession
 * @user_ids: (nullable) (array zero-terminated=1): whom, or %NULL for the
 *   whole room
 * @error: return location for a #GError
 *
 * Sends an invitation to the room; the others' lobbies emit
 * #MatrixRtcGameLobby::invited.
 *
 * Returns: %TRUE when it was queued for sending
 */
gboolean
matrix_rtc_game_session_invite(
	MatrixRtcGameSession *self,
	const gchar * const  *user_ids,
	GError              **error
){
	g_autoptr(MatrixEvent) echo = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), FALSE);
	echo = matrix_rtc_session_send_notification(self->session, MATRIX_RTC_NOTIFICATION_KIND_RING, user_ids, error);
	return echo != NULL;
}

/**
 * matrix_rtc_game_session_open_channel:
 * @self: a #MatrixRtcGameSession
 * @name: the channel's name: printable text without spaces, at most
 *   %MATRIX_RTC_GAME_MAX_ID_LEN bytes
 * @reliable: whether what we send on it has to arrive, in order
 * @error: return location for a #GError
 *
 * Opens a channel.  It may be opened before joining, and should be: what
 * comes for a name nobody opened is dropped.  It stays open for as long as
 * the session exists.
 *
 * Returns: (transfer full) (nullable): the channel (the same one when it is
 *   open already), or %NULL with %MATRIX_ERROR_INVALID_ARGUMENT for a bad
 *   name, or one that is open with the other @reliable
 */
MatrixRtcDataChannel *
matrix_rtc_game_session_open_channel(
	MatrixRtcGameSession *self,
	const gchar          *name,
	gboolean              reliable,
	GError              **error
){
	g_autoptr(MatrixRtcData) data = NULL;
	MatrixRtcDataChannel *channel;

	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	g_return_val_if_fail(name != NULL, NULL);
	channel = g_hash_table_lookup(self->channels, name);
	if (!matrix_rtc_game_id_is_valid(name) || (channel != NULL && channel->reliable != !!reliable))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    channel != NULL ? "The channel is open with another reliability" : "Not a valid channel name");
		return NULL;
	}
	if (channel == NULL)
	{
		channel = g_object_new(MATRIX_RTC_TYPE_DATA_CHANNEL, NULL);
		channel->name = g_strdup(name);
		channel->reliable = !!reliable;
		channel->link = link_ref(self->link);
		g_hash_table_insert(self->channels, channel->name, channel);
		data = link_get(self->link);
		if (data != NULL)
			matrix_rtc_data_open(data, name);
	}
	return g_object_ref(channel);
}

/**
 * matrix_rtc_game_session_get_peers:
 * @self: a #MatrixRtcGameSession
 *
 * Returns: (transfer none): a #GListModel of #MatrixRtcGamePeer: everybody
 *   in the session, us included, reachable or not.  Empty outside of it
 */
GListModel *
matrix_rtc_game_session_get_peers(
	MatrixRtcGameSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	return G_LIST_MODEL(self->peers);
}

/**
 * matrix_rtc_game_session_find_peer:
 * @self: a #MatrixRtcGameSession
 * @peer_id: a peer's id
 *
 * Returns: (transfer full) (nullable): the peer, or %NULL when it is not in
 *   the session (any more)
 */
MatrixRtcGamePeer *
matrix_rtc_game_session_find_peer(
	MatrixRtcGameSession *self,
	const gchar          *peer_id
){
	gint position;

	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	g_return_val_if_fail(peer_id != NULL, NULL);
	position = find_position(self, peer_id);
	return position >= 0 ? g_list_model_get_item(G_LIST_MODEL(self->peers), (guint)position) : NULL;
}

/**
 * matrix_rtc_game_session_get_host:
 * @self: a #MatrixRtcGameSession
 *
 * The peer that has been in the session the longest.  Every player finds
 * the same one.
 *
 * Returns: (transfer full) (nullable): the host, or %NULL outside of a
 *   session
 */
MatrixRtcGamePeer *
matrix_rtc_game_session_get_host(
	MatrixRtcGameSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), NULL);
	return self->host != NULL ? matrix_rtc_game_session_find_peer(self, self->host) : NULL;
}

/**
 * matrix_rtc_game_session_is_host:
 * @self: a #MatrixRtcGameSession
 *
 * Returns: whether we are the host
 */
gboolean
matrix_rtc_game_session_is_host(
	MatrixRtcGameSession *self
){
	g_autoptr(MatrixRtcGamePeer) host = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), FALSE);
	host = matrix_rtc_game_session_get_host(self);
	return host != NULL && host->local;
}

/**
 * matrix_rtc_game_session_get_host_time:
 * @self: a #MatrixRtcGameSession
 *
 * The host's g_get_monotonic_time() now, as well as we know it
 * (matrix_rtc_game_peer_get_clock_offset()): a clock all players share.  It
 * jumps when the host changes.
 *
 * Returns: microseconds, or -1 while the host has not answered
 */
gint64
matrix_rtc_game_session_get_host_time(
	MatrixRtcGameSession *self
){
	g_autoptr(MatrixRtcGamePeer) host = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_GAME_SESSION(self), -1);
	host = matrix_rtc_game_session_get_host(self);
	if (host == NULL || host->rtt < 0)
		return -1;
	return g_get_monotonic_time() + host->offset;
}

/**
 * matrix_rtc_game_session_get_statistics:
 * @self: a #MatrixRtcGameSession
 * @sent: (out) (optional): messages sent, our own pings included
 * @received: (out) (optional): messages received, pings included
 * @rejected: (out) (optional): messages refused: forged, repeated, in clear,
 *   for somebody else, or malformed
 * @undecryptable: (out) (optional): messages whose key never came
 * @dropped: (out) (optional): messages that gave way because a queue was
 *   full, or nobody had opened their channel
 *
 * Counts of this stay in the session; all 0 outside of it.
 */
void
matrix_rtc_game_session_get_statistics(
	MatrixRtcGameSession *self,
	guint64              *sent,
	guint64              *received,
	guint64              *rejected,
	guint64              *undecryptable,
	guint64              *dropped
){
	g_autoptr(MatrixRtcData) data = NULL;
	MatrixRtcDataTotals totals;

	g_return_if_fail(MATRIX_RTC_IS_GAME_SESSION(self));
	memset(&totals, 0, sizeof totals);
	data = link_get(self->link);
	if (data != NULL)
		matrix_rtc_data_get_totals(data, &totals);
	if (sent != NULL)
		*sent = totals.sent;
	if (received != NULL)
		*received = totals.received;
	if (rejected != NULL)
		*rejected = totals.rejected;
	if (undecryptable != NULL)
		*undecryptable = totals.undecryptable;
	if (dropped != NULL)
		*dropped = totals.dropped;
}
