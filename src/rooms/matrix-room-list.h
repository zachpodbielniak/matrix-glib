/* matrix-room-list.h - the client's rooms as a GListModel
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ROOM_LIST_H
#define MATRIX_ROOM_LIST_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "rooms/matrix-room.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_ROOM_LIST (matrix_room_list_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRoomList, matrix_room_list, MATRIX, ROOM_LIST, GObject)

MatrixRoom *
matrix_room_list_lookup(
	MatrixRoomList *self,
	const gchar    *room_id
);

G_END_DECLS

#endif /* MATRIX_ROOM_LIST_H */
