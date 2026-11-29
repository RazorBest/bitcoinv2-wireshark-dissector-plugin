#define WS_BUILD_DLL
#define WS_LOG_DOMAIN "bitcoinv2"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

// Contains WS_VERSION and WS_VERSION_NUM
#include <ws_version.h>

#ifndef WS_VERSION_NUM
#define WS_VERSION_NUM(maj, min, mic) (((maj) * 10000) + ((min) * 100) + (mic))
#endif
#ifndef WS_VERSION
#define WS_VERSION WS_VERSION_NUM(WIRESHARK_VERSION_MAJOR, WIRESHARK_VERSION_MINOR, WIRESHARK_VERSION_MICRO)
#endif

// Top-level header: wireshark.h arrived in 3.7/4.0
#if WS_VERSION >= WS_VERSION_NUM(4, 0, 0)
#include <wireshark.h>
#else
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include <glib.h>
#include <ws_attributes.h>
#include <ws_symbol_export.h>
#endif

#include <epan/dissectors/packet-tcp.h>
#include <epan/exceptions.h>

#ifdef __has_include
#if __has_include(<wsutil/plugins.h>)
#include <wsutil/plugins.h>  // WS_PLUGIN_DESC_DISSECTOR (newer releases only)
#endif
#endif

#ifndef _U_
#if defined(__GNUC__) || defined(__clang__)
#define _U_ __attribute__((unused))
#else
#define _U_
#endif
#endif

// Wireshark 4.4 removed the GLib "g" prefix from tvb_get_guintX / tvb_get_gintX
#if WS_VERSION < WS_VERSION_NUM(4, 4, 0)
#define tvb_get_uint8 tvb_get_guint8
#endif

// heur_dissector_t switched from gboolean to bool in Wireshark 4.3/4.4
#if WS_VERSION >= WS_VERSION_NUM(4, 3, 0)
typedef bool heur_result_t;
#else
typedef gboolean heur_result_t;
#endif

/*
 * Use WS_DLL_PUBLIC_DEF for exported definitions and WS_DLL_PUBLIC for
 * declarations.
 */

// PROJECT_VERSION is provided by cmake
WS_DLL_PUBLIC_DEF const char plugin_version[] = PROJECT_VERSION;
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
#ifdef WS_PLUGIN_DESC_DISSECTOR
WS_DLL_PUBLIC uint32_t plugin_describe(void);
#endif

// ID filled in by proto_register_bitcoinv2
static int proto_bitcoinv2 = -1;

// Will be set by proto_register_bitcoinv2
static dissector_handle_t bitcoinv2_handle;

static heur_result_t dissect_bitcoinv2_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data) {
    return false;
}

static int dissect_bitcoinv2(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data) { return 0; }

static void proto_register_bitcoinv2(void) {
    proto_bitcoinv2 = proto_register_protocol("Bitcoin v2", "bitcoinv2", "bitcoinv2");
    bitcoinv2_handle = register_dissector("bitcoinv2", dissect_bitcoinv2, proto_bitcoinv2);
}

static void proto_reg_handoff_bitcoinv2(void) {
    heur_dissector_add("tcp", dissect_bitcoinv2_heur, "Bitcoin v2 over TCP", "bitcoinv2_tcp", proto_bitcoinv2,
                       HEURISTIC_ENABLE);
}

WS_DLL_PUBLIC void plugin_register(void) {
    static proto_plugin plug;
    plug.register_protoinfo = proto_register_bitcoinv2;
    plug.register_handoff = proto_reg_handoff_bitcoinv2;
    proto_register_plugin(&plug);
}

#ifdef WS_PLUGIN_DESC_DISSECTOR
WS_DLL_PUBLIC uint32_t plugin_describe(void) { return WS_PLUGIN_DESC_DISSECTOR; }
#endif
