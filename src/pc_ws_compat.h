/*
 * PacketCircle - Wireshark version compatibility shims
 *
 * Copyright (C) 2026 Walter Hofstetter
 * https://github.com/netwho/PacketCircle
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * One place for everything that differs between the Wireshark series
 * PacketCircle supports (4.0 .. 5.x). Include this instead of
 * <epan/plugin_if.h> and <cfile.h>.
 */
#ifndef PC_WS_COMPAT_H
#define PC_WS_COMPAT_H

#include "ws_version.h"

/* True when building against Wireshark >= maj.min.
 * Do NOT test VERSION_MINOR alone: 5.0 has minor 0, so "VERSION_MINOR >= 6"
 * would wrongly select the pre-4.6 code paths. */
#define PC_WS_AT_LEAST(maj, min)                                    \
    (WIRESHARK_VERSION_MAJOR > (maj) ||                             \
     (WIRESHARK_VERSION_MAJOR == (maj) && WIRESHARK_VERSION_MINOR >= (min)))

/* Wireshark 5.0 moved the plugin interface out of libwireshark into the new
 * libuiqt_plugin (UI plugin type) and cfile.h into epan/. */
#if PC_WS_AT_LEAST(5, 0)
#  include <ui/plugins/include/plugin_if.h>
#  include <epan/cfile.h>
#else
#  include <epan/plugin_if.h>
#  include <cfile.h>
#endif

/* tvb_get_guint8() was deprecated in 4.2 and removed in 5.0.
 * tvb_get_uint8() exists since 4.4; map it back for 4.0 and 4.2. */
#if !PC_WS_AT_LEAST(4, 4)
#  define tvb_get_uint8 tvb_get_guint8
#endif

#endif /* PC_WS_COMPAT_H */
