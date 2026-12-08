/* matrix-rtc-frame-element-private.h - the matrixrtcencrypt / matrixrtcdecrypt elements
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed: applications create the elements by name
 * (gst_element_factory_make("matrixrtcencrypt", ...)) after
 * matrix_rtc_init(); properties: keyring, identity, media-kind (both),
 * ssrc (encrypt), and the read-only frame counters.
 */

#ifndef MATRIX_RTC_FRAME_ELEMENT_PRIVATE_H
#define MATRIX_RTC_FRAME_ELEMENT_PRIVATE_H

#include <gst/gst.h>

G_BEGIN_DECLS

G_GNUC_INTERNAL gboolean
matrix_rtc_frame_elements_register_internal(void);

G_END_DECLS

#endif /* MATRIX_RTC_FRAME_ELEMENT_PRIVATE_H */
