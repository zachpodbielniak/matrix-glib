/* matrix-rtc-data-private.h - game data over LiveKit's data channels
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Internal: not installed.  The engine between a game session's channels
 * and the SFU's two data channels: it frames, encrypts, queues and sends on
 * a thread of its own, and checks, decrypts and sorts what arrives on
 * whatever thread it arrives on.  It knows nothing of GStreamer: what sends
 * is a #MatrixRtcDataWire.  Every function may be called from any thread
 * unless it says otherwise.
 */

#ifndef MATRIX_RTC_DATA_PRIVATE_H
#define MATRIX_RTC_DATA_PRIVATE_H

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-proto-private.h"

G_BEGIN_DECLS

/* A reliable message in one piece: SCTP splits it, LiveKit's servers and
 * clients take 16 KiB with everything around it. */
#define MATRIX_RTC_DATA_MAX_RELIABLE  (15 * 1024)
/* A lossy one fits one packet on every usual path: split, it would be lost
 * with any of its parts. */
#define MATRIX_RTC_DATA_MAX_LOSSY     (1024)
/* How long a sender's old key still opens packets after its next is used. */
#define MATRIX_RTC_DATA_OLD_KEY_MS    (10000)

typedef struct _MatrixRtcData MatrixRtcData;

/* The connection to the SFU.  @kind is MATRIX_RTC_LK_DATA_RELIABLE or _LOSSY.
 * Both functions are called from the engine's thread. */
typedef struct
{
	/* %FALSE: the channel is gone; the packet is kept if it is reliable */
	gboolean (*send)     (guint kind, GBytes *packet, gpointer user_data);
	/* whether the channel is open and its own queue is short */
	gboolean (*is_ready) (guint kind, gpointer user_data);
} MatrixRtcDataWire;

/* What came of the packets. */
typedef struct
{
	guint64 sent;
	guint64 received;
	guint64 rejected;      /* forged, replayed, in clear, not for us, malformed */
	guint64 undecryptable; /* no key (in time) */
	guint64 dropped;       /* a queue was full */
} MatrixRtcDataTotals;

/* What is known of the way to one other member. */
typedef struct
{
	gint64  last_heard;    /* monotonic us; 0: never */
	gint64  last_pong;     /* monotonic us; 0: never */
	gint64  rtt;           /* us; -1: unknown */
	gint64  offset;        /* us to add to our monotonic clock for theirs */
	guint64 received;
	gdouble loss;          /* of lossy broadcasts, 0 to 1 */
} MatrixRtcDataPeer;

/* One received message, as the inbox holds it. */
struct _MatrixRtcDataMessage
{
	gatomicrefcount  ref_count;
	gchar           *sender;       /* identity */
	GBytes          *payload;
	guint64          sequence;
	gint64           received;     /* monotonic us */
	gboolean         reliable;
};

/*
 * matrix_rtc_data_new:
 * @keyring: (nullable): required when packets are encrypted
 * @identity: our name on the SFU
 * @encrypted: encrypt, and refuse what is not
 */
G_GNUC_INTERNAL MatrixRtcData *
matrix_rtc_data_new(
	MatrixRtcKeyring *keyring,
	const gchar      *identity,
	gboolean          encrypted
);

G_GNUC_INTERNAL MatrixRtcData *matrix_rtc_data_ref(MatrixRtcData *self);
G_GNUC_INTERNAL void matrix_rtc_data_unref(MatrixRtcData *self);

/* Ends the thread and forgets what is queued; whoever still holds a
 * reference can call everything, to no effect.  Not from the wire. */
G_GNUC_INTERNAL void
matrix_rtc_data_stop(
	MatrixRtcData *self
);

/* The connection to send on; %NULL when it is lost.  After that returns the
 * old one is not called again.  Not from the wire itself. */
G_GNUC_INTERNAL void
matrix_rtc_data_set_wire(
	MatrixRtcData           *self,
	const MatrixRtcDataWire *wire,
	gpointer                 user_data
);

/* Something the thread may be waiting for has changed: a channel opened or
 * drained, a key was set, a member came or went. */
G_GNUC_INTERNAL void
matrix_rtc_data_wake(
	MatrixRtcData *self
);

/* The identities of the others in the session: nobody else is heard. */
G_GNUC_INTERNAL void
matrix_rtc_data_set_members(
	MatrixRtcData       *self,
	const gchar * const *identities
);

/* Our ping to everybody goes out every @interval_ms (0: never). */
G_GNUC_INTERNAL void
matrix_rtc_data_set_ping(
	MatrixRtcData *self,
	guint          interval_ms
);

/* Opens the inbox of @topic.  What comes for a topic without one is dropped. */
G_GNUC_INTERNAL void
matrix_rtc_data_open(
	MatrixRtcData *self,
	const gchar   *topic
);

G_GNUC_INTERNAL void
matrix_rtc_data_close(
	MatrixRtcData *self,
	const gchar   *topic
);

/*
 * matrix_rtc_data_send:
 * @destinations: (nullable): identities, or %NULL for everybody
 *
 * Queues one message.  A full queue drops its oldest lossy message for a
 * new one, and refuses a reliable one with %G_IO_ERROR_WOULD_BLOCK.
 */
G_GNUC_INTERNAL gboolean
matrix_rtc_data_send(
	MatrixRtcData       *self,
	gboolean             reliable,
	const gchar         *topic,
	const gchar * const *destinations,
	GBytes              *payload,
	GError             **error
);

/* One packet from the SFU's channel of @kind. */
G_GNUC_INTERNAL void
matrix_rtc_data_receive(
	MatrixRtcData *self,
	guint          kind,
	const guint8  *packet,
	gsize          len
);

/* The oldest message of @topic's inbox, or %NULL. */
G_GNUC_INTERNAL MatrixRtcDataMessage *
matrix_rtc_data_pop(
	MatrixRtcData *self,
	const gchar   *topic
);

/* @func runs on the receiving thread when a message comes into an inbox that
 * was empty.  It may not call the engine.  When this returns, the function
 * set before is not running and is not called again. */
G_GNUC_INTERNAL void
matrix_rtc_data_set_notify(
	MatrixRtcData *self,
	void         (*func)(const gchar *topic, gpointer user_data),
	gpointer       user_data
);

G_GNUC_INTERNAL void
matrix_rtc_data_get_totals(
	MatrixRtcData       *self,
	MatrixRtcDataTotals *totals
);

/* %FALSE when nothing was ever heard from @identity. */
G_GNUC_INTERNAL gboolean
matrix_rtc_data_get_peer(
	MatrixRtcData     *self,
	const gchar       *identity,
	MatrixRtcDataPeer *peer
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcData, matrix_rtc_data_unref)

G_END_DECLS

#endif /* MATRIX_RTC_DATA_PRIVATE_H */
