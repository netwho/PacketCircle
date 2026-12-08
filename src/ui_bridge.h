/*
 * PacketCircle - Wireshark Network Communication Visualization Plugin
 *
 * Copyright (C) 2026 Walter Hofstetter
 * https://github.com/netwho/PacketCircle
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#ifndef UI_BRIDGE_H
#define UI_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declarations - avoid including headers that might have C++ issues */
typedef struct _capture_file capture_file;
typedef struct _analysis_result analysis_result_t;

/* C interface for UI functions */
void circle_vis_open_window(capture_file *cf);
void circle_vis_reload_data(void);
void circle_vis_update_analysis(analysis_result_t *result);
void circle_vis_close_window(void);

/* Allow C code to pump the Qt event loop periodically during long work */
void circle_vis_pump_events(void);

/* Returns a g_malloc'd copy of the current capture file path, or NULL.
 * Caller must g_free() the returned string. */
const char *circle_vis_get_capture_filename(void);

/* Get first/last packet timestamps from Wireshark's parsed frame data.
 * Returns non-zero if at least one packet exists; sets *start_sec and
 * *stop_sec to Unix epoch seconds (as parsed by Wireshark itself). */
int circle_vis_get_capture_time_range(unsigned int *start_sec, unsigned int *stop_sec);

/* Facts about the open capture file for the PDF report. Strings are
 * g_malloc'd (or NULL); free them with circle_vis_free_capture_info(). */
typedef struct {
    char        *encapsulation;   /* link-layer type, e.g. "Ethernet"       */
    char        *file_type;       /* e.g. "Wireshark/... - pcapng"          */
    char        *display_filter;  /* display filter in effect, or NULL      */
    unsigned int frame_count;     /* frames in the capture                  */
    double       first_ts;        /* first / last frame, epoch seconds; 0 = unknown */
    double       last_ts;
} pc_capture_info_t;
int  circle_vis_get_capture_info(pc_capture_info_t *out);
void circle_vis_free_capture_info(pc_capture_info_t *info);

/* Test hook: with PC_REPORT_AUTOTEST=<folder> set, open PacketCircle once the
 * capture is loaded, write one PDF report of each type there and quit. */
void circle_vis_autotest_init(void);

/* Well-known service name of a TCP or UDP port ("https"), or NULL. */
const char *circle_vis_port_service(int is_udp, unsigned int port);

#ifdef __cplusplus
}
#endif

#endif /* UI_BRIDGE_H */
