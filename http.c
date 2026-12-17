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

#include "http.h"
#include "tuya.h"

#include <string.h>

#include <gio/gio.h>
#include <libsoup/soup.h>

struct TuyaHttp
{
  SoupSession *session;
  guint request_timeout_sec;
};

#if defined(HAVE_LIBSOUP_3)
typedef struct
{
  GMainLoop *loop;
  GBytes *body;
  GError *error;
  GCancellable *cancellable;
  guint timeout_id;
  guint timeout_sec;
  gboolean finished;
} TuyaHttpWait;
#endif

void
tuya_http_response_clear (TuyaHttpResponse * r)
{
  if (r == NULL)
    return;
  g_clear_pointer (&r->body, g_bytes_unref);
  r->status = 0;
}

TuyaHttp *
tuya_http_new (GError ** error)
{
  TuyaHttp *self;
  GProxyResolver *resolver;

  (void) error;
  self = g_new0 (TuyaHttp, 1);
  self->session = soup_session_new ();
  self->request_timeout_sec = TUYA_HTTP_REQUEST_TIMEOUT_SEC;

  resolver = g_simple_proxy_resolver_new (NULL, NULL);
#if defined(HAVE_LIBSOUP_3)
  soup_session_set_proxy_resolver (self->session, resolver);
#else
  g_object_set (self->session, "proxy-resolver", resolver, NULL);
#endif
  g_object_unref (resolver);

  /* Soup idle/IO bound slightly above the GCancellable watchdog so the
   * watchdog is what usually wins on a hung peer. */
  soup_session_set_timeout (self->session, self->request_timeout_sec + 5);
  soup_session_set_idle_timeout (self->session,
				 self->request_timeout_sec + 5);

  return self;
}

void
tuya_http_free (TuyaHttp * http)
{
  if (http == NULL)
    return;
  g_clear_object (&http->session);
  g_free (http);
}

void
tuya_http_set_request_timeout_sec (TuyaHttp * http, guint timeout_sec)
{
  g_return_if_fail (http != NULL);

  if (timeout_sec == 0)
    timeout_sec = TUYA_HTTP_REQUEST_TIMEOUT_SEC;
  http->request_timeout_sec = timeout_sec;
  soup_session_set_timeout (http->session, timeout_sec + 5);
  soup_session_set_idle_timeout (http->session, timeout_sec + 5);
}

static SoupMessage *
tuya_http_build_message (const gchar * method,
			 const gchar * url,
			 GHashTable * headers,
			 GBytes * body,
			 const gchar * content_type, GError ** error)
{
  SoupMessage *msg;

  msg = soup_message_new (method, url);
  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		   "invalid HTTP URL or method: %s %s", method, url);
      return NULL;
    }

#if defined(HAVE_LIBSOUP_3)
  {
    SoupMessageHeaders *req_headers = soup_message_get_request_headers (msg);

    if (headers != NULL)
      {
	GHashTableIter iter;
	gpointer key, value;

	g_hash_table_iter_init (&iter, headers);
	while (g_hash_table_iter_next (&iter, &key, &value))
	  soup_message_headers_replace (req_headers,
					(const gchar *) key,
					(const gchar *) value);
      }

    if (body != NULL)
      soup_message_set_request_body_from_bytes (msg, content_type, body);
  }
#else
  {
    if (headers != NULL)
      {
	GHashTableIter iter;
	gpointer key, value;

	g_hash_table_iter_init (&iter, headers);
	while (g_hash_table_iter_next (&iter, &key, &value))
	  soup_message_headers_replace (msg->request_headers,
					(const gchar *) key,
					(const gchar *) value);
      }

    if (body != NULL)
      {
	gsize len = 0;
	gconstpointer data = g_bytes_get_data (body, &len);

	soup_message_set_request (msg,
				  content_type !=
				  NULL ? content_type :
				  "application/octet-stream",
				  SOUP_MEMORY_COPY, data, len);
      }
  }
#endif

  return msg;
}

#if defined(HAVE_LIBSOUP_3)
static void
tuya_http_request_done (GObject * source, GAsyncResult * result,
			gpointer user_data)
{
  TuyaHttpWait *wait = user_data;

  wait->body =
    soup_session_send_and_read_finish (SOUP_SESSION (source), result,
				       &wait->error);
  wait->finished = TRUE;
  if (wait->timeout_id != 0)
    {
      g_source_remove (wait->timeout_id);
      wait->timeout_id = 0;
    }
  g_main_loop_quit (wait->loop);
}

static gboolean
tuya_http_request_timeout (gpointer user_data)
{
  TuyaHttpWait *wait = user_data;

  wait->timeout_id = 0;
  if (!wait->finished)
    {
      tuya_log (G_LOG_LEVEL_WARNING,
		"HTTP request watchdog fired after %u s; cancelling",
		wait->timeout_sec);
      g_cancellable_cancel (wait->cancellable);
    }
  return G_SOURCE_REMOVE;
}
#endif

gboolean
tuya_http_request (TuyaHttp * http,
		   const gchar * method,
		   const gchar * url,
		   GHashTable * headers,
		   GBytes * body,
		   const gchar * content_type,
		   TuyaHttpResponse * out, GError ** error)
{
  SoupMessage *msg;

  g_return_val_if_fail (http != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  memset (out, 0, sizeof (*out));

  msg =
    tuya_http_build_message (method, url, headers, body, content_type, error);
  if (msg == NULL)
    return FALSE;

#if defined(HAVE_LIBSOUP_3)
  {
    TuyaHttpWait wait = { 0 };
    GMainContext *ctx;
    guint timeout_sec = http->request_timeout_sec;

    if (timeout_sec == 0)
      timeout_sec = TUYA_HTTP_REQUEST_TIMEOUT_SEC;

    /* Prefer the cloud thread's pushed default context so the watchdog
     * source and Soup async completion share one loop. */
    ctx = g_main_context_get_thread_default ();
    if (ctx == NULL)
      ctx = g_main_context_default ();

    wait.loop = g_main_loop_new (ctx, FALSE);
    wait.cancellable = g_cancellable_new ();
    wait.timeout_sec = timeout_sec;
    wait.timeout_id =
      g_timeout_add_seconds (timeout_sec, tuya_http_request_timeout, &wait);

    soup_session_send_and_read_async (http->session, msg,
				      G_PRIORITY_DEFAULT, wait.cancellable,
				      tuya_http_request_done, &wait);
    g_main_loop_run (wait.loop);

    if (wait.timeout_id != 0)
      {
	g_source_remove (wait.timeout_id);
	wait.timeout_id = 0;
      }

    g_clear_object (&wait.cancellable);
    g_main_loop_unref (wait.loop);

    if (wait.error != NULL)
      {
	if (g_error_matches (wait.error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
	  {
	    g_clear_error (&wait.error);
	    g_set_error (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
			 "HTTP request timed out after %u seconds: %s %s",
			 timeout_sec, method, url);
	  }
	else
	  g_propagate_error (error, wait.error);
	g_clear_pointer (&wait.body, g_bytes_unref);
	g_object_unref (msg);
	return FALSE;
      }

    out->status = soup_message_get_status (msg);
    out->body = wait.body;
  }
#else
  {
    guint status = soup_session_send_message (http->session, msg);

    out->status = status;
    if (msg->response_body != NULL && msg->response_body->data != NULL)
      out->body =
	g_bytes_new (msg->response_body->data, msg->response_body->length);
    else
      out->body = g_bytes_new_static ("", 0);

    if (status == 0)
      {
	g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		     "HTTP request failed for %s %s", method, url);
	tuya_http_response_clear (out);
	g_object_unref (msg);
	return FALSE;
      }
  }
#endif

  g_object_unref (msg);
  return TRUE;
}
