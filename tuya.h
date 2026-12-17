/*
 * Copyright (C) 2026 Christian Brunello <brncrs@gmail.com>
 *
 * This library is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.  If not, see
 * <https://www.gnu.org/licenses/>.
*/

#ifndef TUYA_CLOUD_H
#define TUYA_CLOUD_H

#include <glib.h>
#include <gio/gio.h>

G_BEGIN_DECLS
#define TUYA_DEFAULT_API_BASE "https://openapi.tuyaeu.com"
#define TUYA_DEFAULT_POLL_INTERVAL_MS (120u * 1000u)
#define TUYA_STATUS_BATCH_MAX 20
/* Per-request HTTP bound (async + GCancellable). Keeps the cloud thread
 * from stalling forever when OpenAPI hangs mid-TLS/response. */
#define TUYA_HTTP_REQUEST_TIMEOUT_SEC ((guint) 30)
typedef struct TuyaHttp TuyaHttp;

typedef struct
{
  gchar *api_base;
  gchar *access_id;
  gchar *access_secret;
  guint poll_interval_ms;
  gboolean autodiscover;
  /* gchar* device ids; empty = discover all when autodiscover */
  GPtrArray *device_allowlist;
} TuyaOptions;

typedef enum
{
  TUYA_DP_BOOL = 0,
  TUYA_DP_NUMBER,
  TUYA_DP_ENUM,
  TUYA_DP_OTHER
} TuyaDpKind;

typedef struct
{
  gchar *code;
  TuyaDpKind kind;
  gboolean writable;
  /* For ENUM: owned strings in range order (index = position). */
  GPtrArray *enum_range;
} TuyaDpMeta;

typedef struct
{
  gchar *id;
  gchar *name;
  gchar *product_id;
  gboolean online;
  /* code → TuyaDpMeta* */
  GHashTable *dps;
} TuyaDevice;

typedef struct
{
  const TuyaOptions *opt;
  TuyaHttp *http;
  gchar *access_token;
  gint64 token_expire_monotonic_us;	/* g_get_monotonic_time() deadline */

  /* TuyaDevice* */
  GPtrArray *devices;
  /* id → TuyaDevice* (borrowed from devices) */
  GHashTable *devices_by_id;
} TuyaContext;

void
tuya_log (GLogLevelFlags level, const char *fmt, ...)
G_GNUC_PRINTF (2, 3);

     void tuya_options_init_defaults (TuyaOptions * opt);
     void tuya_options_clear (TuyaOptions * opt);

     gboolean tuya_parse_duration_ms (const char *text,
				      guint64 * out_ms,
				      gboolean allow_zero, GError ** error);

     gchar *tuya_hmac_sha256_hex_upper (const gchar * key,
					const gchar * message);

     void tuya_dp_meta_free (TuyaDpMeta * meta);
     void tuya_device_free (TuyaDevice * dev);

     gint tuya_enum_index_for_string (TuyaDpMeta * meta, const gchar * s,
				      gboolean sticky);
     const gchar *tuya_enum_string_for_index (const TuyaDpMeta * meta,
					      gint index);

G_END_DECLS
#endif /* TUYA_CLOUD_H */
