/* matrix-room-list-private.h - internal mutators of MatrixRoomList
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ROOM_LIST_PRIVATE_H
#define MATRIX_ROOM_LIST_PRIVATE_H

#include "rooms/matrix-room-list.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL MatrixRoomList *
matrix_room_list_new_internal(void);

G_GNUC_INTERNAL void
matrix_room_list_add_internal(
	MatrixRoomList *self,
	MatrixRoom     *room
);

G_GNUC_INTERNAL void
matrix_room_list_remove_internal(
	MatrixRoomList *self,
	MatrixRoom     *room
);

G_GNUC_INTERNAL void
matrix_room_list_clear_internal(
	MatrixRoomList *self
);

G_END_DECLS

#endif /* MATRIX_ROOM_LIST_PRIVATE_H */
