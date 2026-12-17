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

#ifndef TUYA_HTTP_H
#define TUYA_HTTP_H

#include <glib.h>

G_BEGIN_DECLS typedef struct TuyaHttp TuyaHttp;

typedef struct
{
  guint status;
  GBytes *body;
} TuyaHttpResponse;

void tuya_http_response_clear (TuyaHttpResponse * r);

TuyaHttp *tuya_http_new (GError ** error);
void tuya_http_free (TuyaHttp * http);

/* Override the per-request watchdog (default TUYA_HTTP_REQUEST_TIMEOUT_SEC).
 * Zero restores the default. Also updates SoupSession timeout/idle-timeout. */
void tuya_http_set_request_timeout_sec (TuyaHttp * http, guint timeout_sec);

gboolean tuya_http_request (TuyaHttp * http,
			    const gchar * method,
			    const gchar * url,
			    GHashTable * headers,
			    GBytes * body,
			    const gchar * content_type,
			    TuyaHttpResponse * out, GError ** error);

G_END_DECLS
#endif /* TUYA_HTTP_H */
