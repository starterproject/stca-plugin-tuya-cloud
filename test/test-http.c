/*
 * stca-plugin-tuya-cloud - test-http.c
 *
 * Local HTTP tests: happy path + hung peer cancelled by the watchdog.
 *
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

#include "config.h"

#include <glib.h>
#include <gio/gio.h>
#include <libsoup/soup.h>

#include "http.h"

#if !defined(HAVE_LIBSOUP_3)

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_skip ("libsoup-3.0 required for HTTP watchdog tests");
  return g_test_run ();
}

#else

typedef struct
{
  GMainContext *ctx;
  GMainLoop *loop;
  SoupServer *server;
  GThread *thread;
  guint16 port;
  GList *paused;
} TestHttpServer;

static void
ok_handler (SoupServer * server,
	    SoupServerMessage * msg,
	    const char *path, GHashTable * query, gpointer user_data)
{
  (void) server;
  (void) path;
  (void) query;
  (void) user_data;

  soup_server_message_set_status (msg, SOUP_STATUS_OK, NULL);
  soup_server_message_set_response (msg, "application/json",
				    SOUP_MEMORY_STATIC, "{\"ok\":true}", 11);
}

static void
hang_handler (SoupServer * server,
	      SoupServerMessage * msg,
	      const char *path, GHashTable * query, gpointer user_data)
{
  TestHttpServer *hs = user_data;

  (void) path;
  (void) query;

  g_object_ref (msg);
  soup_server_pause_message (server, msg);
  hs->paused = g_list_prepend (hs->paused, msg);
}

static gpointer
server_thread_func (gpointer data)
{
  TestHttpServer *hs = data;

  g_main_context_push_thread_default (hs->ctx);
  g_main_loop_run (hs->loop);
  g_main_context_pop_thread_default (hs->ctx);
  return NULL;
}

static TestHttpServer *
test_http_server_start (SoupServerCallback handler, GError ** error)
{
  TestHttpServer *hs;
  GSList *uris;

  hs = g_new0 (TestHttpServer, 1);
  hs->ctx = g_main_context_new ();
  hs->loop = g_main_loop_new (hs->ctx, FALSE);
  hs->server = soup_server_new ("server-header", "tuya-test", NULL);

  soup_server_add_handler (hs->server, NULL, handler, hs, NULL);

  if (!soup_server_listen_local (hs->server, 0, 0, error))
    {
      g_object_unref (hs->server);
      g_main_loop_unref (hs->loop);
      g_main_context_unref (hs->ctx);
      g_free (hs);
      return NULL;
    }

  uris = soup_server_get_uris (hs->server);
  g_assert_nonnull (uris);
  {
    GUri *guri = uris->data;

    hs->port = (guint16) g_uri_get_port (guri);
  }
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);

  hs->thread = g_thread_new ("tuya-http-test", server_thread_func, hs);
  return hs;
}

static void
test_http_server_stop (TestHttpServer * hs)
{
  GList *l;

  if (hs == NULL)
    return;

  for (l = hs->paused; l != NULL; l = l->next)
    {
      SoupServerMessage *msg = l->data;

      soup_server_unpause_message (hs->server, msg);
      soup_server_message_set_status (msg, SOUP_STATUS_SERVICE_UNAVAILABLE,
				      NULL);
      g_object_unref (msg);
    }
  g_list_free (hs->paused);
  hs->paused = NULL;

  g_main_loop_quit (hs->loop);
  g_thread_join (hs->thread);
  g_clear_object (&hs->server);
  g_main_loop_unref (hs->loop);
  g_main_context_unref (hs->ctx);
  g_free (hs);
}

static void
test_http_ok (void)
{
  TestHttpServer *hs;
  TuyaHttp *http;
  TuyaHttpResponse rsp = { 0 };
  GError *error = NULL;
  gchar *url;
  gint64 t0, elapsed_ms;

  hs = test_http_server_start (ok_handler, &error);
  g_assert_no_error (error);
  g_assert_nonnull (hs);

  http = tuya_http_new (&error);
  g_assert_no_error (error);
  tuya_http_set_request_timeout_sec (http, 2);

  url = g_strdup_printf ("http://127.0.0.1:%u/ok", hs->port);
  t0 = g_get_monotonic_time ();
  g_assert_true (tuya_http_request
		 (http, "GET", url, NULL, NULL, NULL, &rsp, &error));
  elapsed_ms = (g_get_monotonic_time () - t0) / 1000;
  g_assert_no_error (error);
  g_assert_cmpuint (rsp.status, ==, 200);
  g_assert_cmpint (elapsed_ms, <, 2000);

  tuya_http_response_clear (&rsp);
  g_free (url);
  tuya_http_free (http);
  test_http_server_stop (hs);
}

static gboolean
hang_test_fatal_handler (const gchar * log_domain,
			 GLogLevelFlags log_level,
			 const gchar * message, gpointer user_data)
{
  (void) message;
  (void) user_data;

  if (g_strcmp0 (log_domain, "tuya-cloud") == 0
      && (log_level & G_LOG_LEVEL_WARNING) != 0)
    return FALSE;
  return TRUE;
}

static void
test_http_hang_times_out (void)
{
  TestHttpServer *hs;
  TuyaHttp *http;
  TuyaHttpResponse rsp = { 0 };
  GError *error = NULL;
  gchar *url;
  gint64 t0, elapsed_ms;

  hs = test_http_server_start (hang_handler, &error);
  g_assert_no_error (error);
  g_assert_nonnull (hs);

  http = tuya_http_new (&error);
  g_assert_no_error (error);
  tuya_http_set_request_timeout_sec (http, 2);

  url = g_strdup_printf ("http://127.0.0.1:%u/hang", hs->port);
  t0 = g_get_monotonic_time ();
  g_test_log_set_fatal_handler (hang_test_fatal_handler, NULL);
  g_assert_false (tuya_http_request
		  (http, "GET", url, NULL, NULL, NULL, &rsp, &error));
  g_test_log_set_fatal_handler (NULL, NULL);
  elapsed_ms = (g_get_monotonic_time () - t0) / 1000;

  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT);
  g_assert_cmpint (elapsed_ms, >=, 1800);
  g_assert_cmpint (elapsed_ms, <, 8000);

  g_clear_error (&error);
  tuya_http_response_clear (&rsp);
  g_free (url);
  tuya_http_free (http);
  test_http_server_stop (hs);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/tuya/http/ok", test_http_ok);
  g_test_add_func ("/tuya/http/hang-times-out", test_http_hang_times_out);
  return g_test_run ();
}

#endif /* HAVE_LIBSOUP_3 */
