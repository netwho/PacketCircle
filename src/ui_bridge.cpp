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

#include "ui_bridge.h"
#include "ui_main_window.h"
#include "packet_analyzer.h"
#include <QApplication>
#include <QWidget>
#include <QMessageBox>
#include <QDebug>
#include <QTimer>
#include <QCoreApplication>
#include <wsutil/wslog.h>
#include "pc_ws_compat.h"   /* plugin_if.h + cfile.h, per Wireshark version */
#include <epan/frame_data.h>
#include <epan/addr_resolv.h>
#include <wiretap/wtap.h>
#include <cstring>

#define WS_LOG_DOMAIN "circle_vis"

/* Ensure C++ linkage for this file */
#ifdef __cplusplus
extern "C" {
#endif

/* Forward declaration for plugin_if callback */
void* extract_capture_file(capture_file *cf, void *user_data);

/* Event pump callable from C to keep UI responsive during long tasks */
void circle_vis_pump_events(void)
{
    QCoreApplication::processEvents(QEventLoop::AllEvents, 25);
}

#ifdef __cplusplus
} /* extern "C" */
#endif

/* Global main window instance */
static MainWindow *g_main_window = NULL;

#ifdef __cplusplus
extern "C" {
#endif

void circle_vis_open_window(capture_file *cf)
{
    qDebug() << "circle_vis_open_window: called with cf=" << (void*)cf;

    /* Create or show main window */
    if (!g_main_window) {
        qDebug() << "circle_vis_open_window: Creating new MainWindow";
        g_main_window = new MainWindow(NULL);
    }

    /* If cf is NULL, try to get it using plugin_if API from C++ side */
    if (!cf) {
        qDebug() << "circle_vis_open_window: cf is NULL, trying plugin_if_get_capture_file";
        cf = (capture_file *)plugin_if_get_capture_file(extract_capture_file, NULL);
        if (cf) {
            qDebug() << "circle_vis_open_window: Got capture_file from plugin_if: state=" << cf->state << "count=" << cf->count;
            ws_log(WS_LOG_DOMAIN, LOG_LEVEL_INFO, "Got capture_file from plugin_if_get_capture_file in C++: state=%d, count=%u", 
                   cf->state, cf->count);
        } else {
            qDebug() << "circle_vis_open_window: plugin_if_get_capture_file returned NULL";
            ws_log(WS_LOG_DOMAIN, LOG_LEVEL_WARNING, "plugin_if_get_capture_file returned NULL in C++");
        }
    } else {
        qDebug() << "circle_vis_open_window: cf provided, state=" << cf->state << "count=" << cf->count;
    }

    /* Show the window immediately so the user sees UI feedback */
    g_main_window->show();
    g_main_window->raise();
    g_main_window->activateWindow();
    circle_vis_pump_events();

    /* Analyze current capture if available */
    /* packet_analyzer_analyze will check if cf is valid */
    if (cf) {
        qDebug() << "circle_vis_open_window: Calling packet_analyzer_analyze";
        /* Analyse with the mode restored from preferences (MAC or IP) */
        analysis_result_t *result = packet_analyzer_analyze(cf, g_main_window->getUseMAC());
        if (result) {
            /* Log what we're passing to UI */
            guint pairs_count = result->pairs ? g_list_length(result->pairs) : 0;
            qDebug() << "circle_vis_open_window: Got result with" << pairs_count << "pairs";
            ws_log(WS_LOG_DOMAIN, LOG_LEVEL_INFO, "Passing %u pairs to UI", pairs_count);
            g_main_window->updateAnalysis(result);
        } else {
            qDebug() << "circle_vis_open_window: packet_analyzer_analyze returned NULL";
            ws_log(WS_LOG_DOMAIN, LOG_LEVEL_WARNING, "packet_analyzer_analyze returned NULL");
        }
    } else {
        qDebug() << "circle_vis_open_window: No capture file available";
        ws_log(WS_LOG_DOMAIN, LOG_LEVEL_WARNING, "No capture file available");
    }
}

/* Helper function for plugin_if_get_capture_file callback */
extern "C" void* extract_capture_file(capture_file *cf, void *user_data)
{
    (void)user_data;
    return (void*)cf;
}

void circle_vis_reload_data(void)
{
    qDebug() << "circle_vis_reload_data: called";

    /* Ensure main window exists */
    if (!g_main_window) {
        qDebug() << "circle_vis_reload_data: MainWindow doesn't exist, creating it";
        circle_vis_open_window(NULL);
        return;
    }

    /* Get current capture file */
    capture_file *cf = (capture_file *)plugin_if_get_capture_file(extract_capture_file, NULL);
    if (cf) {
        qDebug() << "circle_vis_reload_data: Got capture_file: state=" << cf->state << "count=" << cf->count;
        ws_log(WS_LOG_DOMAIN, LOG_LEVEL_INFO, "Reloading data: state=%d, count=%u", cf->state, cf->count);
        
        /* Re-analyze with current settings from MainWindow */
        gboolean use_mac = g_main_window->getUseMAC();
        qDebug() << "circle_vis_reload_data: Using MAC=" << use_mac;
        analysis_result_t *result = packet_analyzer_analyze(cf, use_mac);
        if (result) {
            guint pairs_count = result->pairs ? g_list_length(result->pairs) : 0;
            qDebug() << "circle_vis_reload_data: Got result with" << pairs_count << "pairs";
            ws_log(WS_LOG_DOMAIN, LOG_LEVEL_INFO, "Reloaded data: %u pairs", pairs_count);
            g_main_window->updateAnalysis(result);
        } else {
            qDebug() << "circle_vis_reload_data: packet_analyzer_analyze returned NULL";
            ws_log(WS_LOG_DOMAIN, LOG_LEVEL_WARNING, "packet_analyzer_analyze returned NULL during reload");
        }
    } else {
        qDebug() << "circle_vis_reload_data: No capture file available";
        ws_log(WS_LOG_DOMAIN, LOG_LEVEL_WARNING, "No capture file available for reload");
        QMessageBox::warning(g_main_window, "Reload Data", 
                            "No capture file is currently loaded in Wireshark.\n\nPlease open a PCAP file first.");
    }
}

void circle_vis_update_analysis(analysis_result_t *result)
{
    if (g_main_window && result) {
        g_main_window->updateAnalysis(result);
    }
}

void circle_vis_close_window(void)
{
    if (g_main_window) {
        g_main_window->close();
        delete g_main_window;
        g_main_window = NULL;
    }
}

const char *circle_vis_get_capture_filename(void)
{
    capture_file *cf = (capture_file *)plugin_if_get_capture_file(extract_capture_file, NULL);
    if (cf && cf->filename)
        return g_strdup(cf->filename);
    return NULL;
}

int circle_vis_get_capture_time_range(unsigned int *start_sec, unsigned int *stop_sec)
{
    capture_file *cf = (capture_file *)plugin_if_get_capture_file(extract_capture_file, NULL);
    if (!cf || cf->count == 0 || !cf->provider.frames)
        return 0;

    frame_data *first = frame_data_sequence_find(cf->provider.frames, 1);
    if (!first)
        return 0;

    frame_data *last = frame_data_sequence_find(cf->provider.frames, cf->count);

    if (start_sec) *start_sec = (unsigned int)first->abs_ts.secs;
    if (stop_sec)  *stop_sec  = (unsigned int)(last ? last->abs_ts.secs : first->abs_ts.secs);
    return 1;
}

int circle_vis_get_capture_info(pc_capture_info_t *out)
{
    if (!out) return 0;
    memset(out, 0, sizeof *out);
    capture_file *cf = (capture_file *)plugin_if_get_capture_file(extract_capture_file, NULL);
    if (!cf) return 0;

    if (cf->lnk_t == WTAP_ENCAP_PER_PACKET) {
        out->encapsulation = g_strdup("Per packet (mixed link types)");
    } else {
        const char *e = wtap_encap_description(cf->lnk_t);
        if (e && *e) out->encapsulation = g_strdup(e);
    }
    const char *ft = wtap_file_type_subtype_description(cf->cd_t);
    if (ft && *ft) out->file_type = g_strdup(ft);
    if (cf->dfilter && *cf->dfilter) out->display_filter = g_strdup(cf->dfilter);
    out->frame_count = cf->count;

    if (cf->count > 0 && cf->provider.frames) {
        frame_data *first = frame_data_sequence_find(cf->provider.frames, 1);
        frame_data *last  = frame_data_sequence_find(cf->provider.frames, cf->count);
        if (first) out->first_ts = (double)first->abs_ts.secs + first->abs_ts.nsecs / 1e9;
        if (last)  out->last_ts  = (double)last->abs_ts.secs  + last->abs_ts.nsecs  / 1e9;
    }
    return 1;
}

void circle_vis_free_capture_info(pc_capture_info_t *info)
{
    if (!info) return;
    g_free(info->encapsulation);
    g_free(info->file_type);
    g_free(info->display_filter);
    memset(info, 0, sizeof *info);
}

void circle_vis_autotest_init(void)
{
    const char *dir = g_getenv("PC_REPORT_AUTOTEST");
    if (!dir || !*dir || !QCoreApplication::instance())
        return;
    const QString out = QString::fromUtf8(dir);
    QTimer *t = new QTimer(QCoreApplication::instance());
    t->setInterval(2000);
    QObject::connect(t, &QTimer::timeout, [t, out]() {
        capture_file *cf = (capture_file *)plugin_if_get_capture_file(extract_capture_file, NULL);
        if (!cf || cf->state != FILE_READ_DONE || cf->count == 0)
            return;
        t->stop();
        t->deleteLater();
        circle_vis_open_window(cf);
        if (g_main_window)
            g_main_window->writeAutotestReports(out);
        const bool quit = !g_getenv("PC_REPORT_AUTOTEST_KEEP");
        if (g_main_window && g_getenv("PC_UI_AUTOTEST"))
            g_main_window->writeAutotestShots(out, quit);   /* quits when done */
        else if (quit)
            QCoreApplication::quit();
    });
    t->start();
}

const char *circle_vis_port_service(int is_udp, unsigned int port)
{
    return try_serv_name_lookup(is_udp ? PT_UDP : PT_TCP, port);
}

#ifdef __cplusplus
} /* extern "C" */
#endif
