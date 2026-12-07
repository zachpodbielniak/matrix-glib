/* matrix-room-list.c - the client's rooms as a GListModel
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Rooms in the order the client learned about them.  Only the client
 * adds and removes rooms; applications observe items-changed and sort or
 * filter with GTK's list models.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-list-private.h"

struct _MatrixRoomList
{
	GObject     parent_instance;

	GPtrArray  *rooms;    /* MatrixRoom*, owned */
	GHashTable *by_id;    /* room id -> MatrixRoom* (borrowed) */
};

static void matrix_room_list_model_init(GListModelInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixRoomList, matrix_room_list, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(G_TYPE_LIST_MODEL, matrix_room_list_model_init))

static GType
matrix_room_list_get_item_type(
	GListModel *list
){
	return MATRIX_TYPE_ROOM;
}

static guint
matrix_room_list_get_n_items(
	GListModel *list
){
	return MATRIX_ROOM_LIST(list)->rooms->len;
}

static gpointer
matrix_room_list_get_item(
	GListModel *list,
	guint       position
){
	MatrixRoomList *self;

	self = MATRIX_ROOM_LIST(list);
	if (position >= self->rooms->len)
		return NULL;
	return g_object_ref(g_ptr_array_index(self->rooms, position));
}

static void
matrix_room_list_model_init(
	GListModelInterface *iface
){
	iface->get_item_type = matrix_room_list_get_item_type;
	iface->get_n_items = matrix_room_list_get_n_items;
	iface->get_item = matrix_room_list_get_item;
}

static void
matrix_room_list_finalize(
	GObject *object
){
	MatrixRoomList *self;

	self = MATRIX_ROOM_LIST(object);
	g_hash_table_unref(self->by_id);
	g_ptr_array_unref(self->rooms);
	G_OBJECT_CLASS(matrix_room_list_parent_class)->finalize(object);
}

static void
matrix_room_list_class_init(
	MatrixRoomListClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_room_list_finalize;
}

static void
matrix_room_list_init(
	MatrixRoomList *self
){
	self->rooms = g_ptr_array_new_with_free_func(g_object_unref);
	self->by_id = g_hash_table_new(g_str_hash, g_str_equal);
}

MatrixRoomList *
matrix_room_list_new_internal(void)
{
	return g_object_new(MATRIX_TYPE_ROOM_LIST, NULL);
}

void
matrix_room_list_add_internal(
	MatrixRoomList *self,
	MatrixRoom     *room
){
	g_ptr_array_add(self->rooms, g_object_ref(room));
	g_hash_table_insert(self->by_id, (gpointer)matrix_room_get_room_id(room), room);
	g_list_model_items_changed(G_LIST_MODEL(self), self->rooms->len - 1, 0, 1);
}

void
matrix_room_list_remove_internal(
	MatrixRoomList *self,
	MatrixRoom     *room
){
	guint index;

	if (!g_ptr_array_find(self->rooms, room, &index))
		return;
	g_hash_table_remove(self->by_id, matrix_room_get_room_id(room));
	g_ptr_array_remove_index(self->rooms, index);
	g_list_model_items_changed(G_LIST_MODEL(self), index, 1, 0);
}

void
matrix_room_list_clear_internal(
	MatrixRoomList *self
){
	guint n;

	n = self->rooms->len;
	g_hash_table_remove_all(self->by_id);
	g_ptr_array_set_size(self->rooms, 0);
	if (n > 0)
		g_list_model_items_changed(G_LIST_MODEL(self), 0, n, 0);
}

/**
 * matrix_room_list_lookup:
 * @self: a #MatrixRoomList
 * @room_id: a room id
 *
 * Returns: (transfer none) (nullable): the room, or %NULL
 */
MatrixRoom *
matrix_room_list_lookup(
	MatrixRoomList *self,
	const gchar    *room_id
){
	g_return_val_if_fail(MATRIX_IS_ROOM_LIST(self), NULL);
	g_return_val_if_fail(room_id != NULL, NULL);
	return g_hash_table_lookup(self->by_id, room_id);
}
