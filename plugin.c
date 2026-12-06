/*
 * starter-configurable-adapter - tuya-cloud plugin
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

#include <stdlib.h>
#include <string.h>
#include <gmodule.h>
#include <gio/gio.h>
#include <libxml/tree.h>

#include "starter/configurable-adapter/plugin.h"

#include "tuya.h"
#include "api.h"

#define LOGI(msg...) g_log("tuya-cloud", G_LOG_LEVEL_INFO, msg)
#define LOGW(msg...) g_log("tuya-cloud", G_LOG_LEVEL_WARNING, msg)

#define STCA_TYPE_TUYA (stca_tuya_get_type())
G_DECLARE_FINAL_TYPE (STCATuya, stca_tuya, STCA, TUYA, STCAPlugin)
     struct _STCATuya
     {
       STCAPlugin parent_instance;

       TuyaOptions opt;
       TuyaContext ctx;

       guint timer_id;

       GThread *cloud_thread;
       GMainContext *cloud_ctx;
       GMainLoop *cloud_loop;
       gboolean cloud_started;
       gboolean ctx_open;

       GMutex state_mutex;
       GCond start_cond;
       gboolean start_done;
       GError *start_error;

       gboolean poll_queued;
       gboolean poll_inflight;
       gboolean poll_wanted;
     };

G_DEFINE_TYPE (STCATuya, stca_tuya, STCA_TYPE_PLUGIN)
     static gchar *xml_child_text (xmlNodePtr node, const char *name)
{
  xmlNodePtr child;

  for (child = node->children; child != NULL; child = child->next)
    {
      xmlChar *content;
      gchar *out;

      if (child->type != XML_ELEMENT_NODE)
	continue;
      if (xmlStrcmp (child->name, (const xmlChar *) name) != 0)
	continue;

      content = xmlNodeGetContent (child);
      if (content == NULL)
	return NULL;
      out = g_strdup ((const char *) content);
      xmlFree (content);
      g_strstrip (out);
      return out;
    }

  return NULL;
}

static gboolean
xml_child_flag (xmlNodePtr node, const char *name, gboolean * out)
{
  gchar *text;

  text = xml_child_text (node, name);
  if (text == NULL)
    return TRUE;

  *out = !(g_strcmp0 (text, "0") == 0
	   || g_ascii_strcasecmp (text, "false") == 0
	   || g_ascii_strcasecmp (text, "no") == 0 || *text == '\0');
  g_free (text);
  return TRUE;
}

static gboolean
stca_tuya_configure (STCAPlugin * plugin, xmlNodePtr node, GError ** error)
{
  STCATuya *self = STCA_TUYA (plugin);
  gchar *tmp;
  guint64 poll_ms = 0;
  xmlNodePtr child;

  tuya_options_clear (&self->opt);
  tuya_options_init_defaults (&self->opt);

  tmp = xml_child_text (node, "api-base");
  if (tmp != NULL && *tmp != '\0')
    {
      g_free (self->opt.api_base);
      self->opt.api_base = tmp;
    }
  else
    g_free (tmp);

  self->opt.access_id = xml_child_text (node, "access-id");
  self->opt.access_secret = xml_child_text (node, "access-secret");

  if (self->opt.access_id == NULL || *self->opt.access_id == '\0'
      || self->opt.access_secret == NULL || *self->opt.access_secret == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		   "tuya-cloud requires <access-id> and <access-secret>");
      return FALSE;
    }

  tmp = xml_child_text (node, "poll-interval");
  if (tmp != NULL)
    {
      if (!tuya_parse_duration_ms (tmp, &poll_ms, FALSE, error))
	{
	  g_free (tmp);
	  return FALSE;
	}
      g_free (tmp);
      if (poll_ms > G_MAXUINT)
	{
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		       "poll-interval too large");
	  return FALSE;
	}
      self->opt.poll_interval_ms = (guint) poll_ms;
    }

  xml_child_flag (node, "autodiscover", &self->opt.autodiscover);

  for (child = node->children; child != NULL; child = child->next)
    {
      xmlChar *id_attr;
      gchar *id;

      if (child->type != XML_ELEMENT_NODE)
	continue;
      if (xmlStrcmp (child->name, (const xmlChar *) "device") != 0)
	continue;

      id_attr = xmlGetProp (child, (const xmlChar *) "id");
      if (id_attr == NULL)
	{
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		       "<device> requires id attribute");
	  return FALSE;
	}
      id = g_strdup ((const char *) id_attr);
      xmlFree (id_attr);
      g_strstrip (id);
      if (*id == '\0')
	{
	  g_free (id);
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		       "<device id> is empty");
	  return FALSE;
	}
      g_ptr_array_add (self->opt.device_allowlist, id);
    }

  LOGI ("configured api-base=%s poll=%ums autodiscover=%s allowlist=%u",
	self->opt.api_base, self->opt.poll_interval_ms,
	self->opt.autodiscover ? "true" : "false",
	self->opt.device_allowlist->len);
  return TRUE;
}

typedef struct
{
  STCATuya *self;
  GHashTable *batch;
  GError *error;
} TuyaPollResult;

static void
tuya_poll_result_free (TuyaPollResult * r)
{
  if (r == NULL)
    return;
  if (r->batch)
    g_hash_table_unref (r->batch);
  g_clear_error (&r->error);
  g_clear_object (&r->self);
  g_free (r);
}

static gboolean
tuya_poll_emit_idle (gpointer user_data)
{
  TuyaPollResult *r = user_data;

  if (r->error != NULL)
    {
      LOGW ("poll failed: %s", r->error->message);
    }
  else if (r->batch != NULL && g_hash_table_size (r->batch) > 0)
    {
      stca_plugin_emit_data_ready (STCA_PLUGIN (r->self), r->batch);
      LOGI ("emitted %u value(s)", g_hash_table_size (r->batch));
    }

  tuya_poll_result_free (r);
  return G_SOURCE_REMOVE;
}

static void stca_tuya_schedule_poll (STCATuya * self);

static gboolean
tuya_cloud_run_poll (gpointer user_data)
{
  STCATuya *self = user_data;
  TuyaPollResult *result;
  gboolean ok;
  gboolean again = FALSE;

  g_mutex_lock (&self->state_mutex);
  self->poll_queued = FALSE;
  self->poll_inflight = TRUE;
  g_mutex_unlock (&self->state_mutex);

  result = g_new0 (TuyaPollResult, 1);
  result->self = g_object_ref (self);
  result->batch = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
					 (GDestroyNotify) stca_value_free);

  ok = tuya_api_poll (&self->ctx, result->batch, &result->error);
  if (!ok)
    g_clear_pointer (&result->batch, g_hash_table_unref);

  g_mutex_lock (&self->state_mutex);
  self->poll_inflight = FALSE;
  if (self->poll_wanted)
    {
      self->poll_wanted = FALSE;
      again = TRUE;
    }
  g_mutex_unlock (&self->state_mutex);

  g_idle_add (tuya_poll_emit_idle, result);

  if (again)
    stca_tuya_schedule_poll (self);

  return G_SOURCE_REMOVE;
}

typedef struct
{
  STCATuya *self;
  GHashTable *values;		/* owned for duration of job; gchar* → gdouble* */
  gboolean ok;
  GError *error;
  GMutex mutex;
  GCond cond;
  gboolean done;
} TuyaWriteJob;

static gboolean
tuya_cloud_run_write (gpointer user_data)
{
  TuyaWriteJob *job = user_data;

  job->ok = tuya_api_set_values (&job->self->ctx, job->values, &job->error);

  g_mutex_lock (&job->mutex);
  job->done = TRUE;
  g_cond_signal (&job->cond);
  g_mutex_unlock (&job->mutex);
  return G_SOURCE_REMOVE;
}

static gboolean
tuya_cloud_quit (gpointer user_data)
{
  STCATuya *self = user_data;

  if (self->cloud_loop != NULL)
    g_main_loop_quit (self->cloud_loop);
  return G_SOURCE_REMOVE;
}

static gpointer
tuya_cloud_thread_func (gpointer user_data)
{
  STCATuya *self = user_data;
  GError *error = NULL;

  g_main_context_push_thread_default (self->cloud_ctx);

  if (!tuya_context_open (&self->ctx, &self->opt, &error))
    {
      g_mutex_lock (&self->state_mutex);
      self->start_error = error;
      self->ctx_open = FALSE;
      self->start_done = TRUE;
      g_cond_signal (&self->start_cond);
      g_mutex_unlock (&self->state_mutex);

      g_main_context_pop_thread_default (self->cloud_ctx);
      return NULL;
    }

  g_mutex_lock (&self->state_mutex);
  self->ctx_open = TRUE;
  self->start_done = TRUE;
  g_cond_signal (&self->start_cond);
  g_mutex_unlock (&self->state_mutex);

  self->cloud_loop = g_main_loop_new (self->cloud_ctx, FALSE);
  g_main_loop_run (self->cloud_loop);

  tuya_context_close (&self->ctx);

  g_mutex_lock (&self->state_mutex);
  self->ctx_open = FALSE;
  g_mutex_unlock (&self->state_mutex);

  g_clear_pointer (&self->cloud_loop, g_main_loop_unref);
  g_main_context_pop_thread_default (self->cloud_ctx);
  return NULL;
}

static void
stca_tuya_schedule_poll (STCATuya * self)
{
  g_return_if_fail (self != NULL);

  g_mutex_lock (&self->state_mutex);
  if (!self->ctx_open || self->cloud_ctx == NULL)
    {
      g_mutex_unlock (&self->state_mutex);
      return;
    }

  if (self->poll_queued || self->poll_inflight)
    {
      self->poll_wanted = TRUE;
      g_mutex_unlock (&self->state_mutex);
      return;
    }

  self->poll_queued = TRUE;
  g_mutex_unlock (&self->state_mutex);

  g_main_context_invoke_full (self->cloud_ctx,
			      G_PRIORITY_DEFAULT,
			      tuya_cloud_run_poll,
			      g_object_ref (self), g_object_unref);
}

static gboolean
stca_tuya_tick (gpointer user_data)
{
  stca_tuya_schedule_poll (STCA_TUYA (user_data));
  return G_SOURCE_CONTINUE;
}

static gboolean
stca_tuya_start (STCAPlugin * plugin, GError ** error)
{
  STCATuya *self = STCA_TUYA (plugin);

  if (self->cloud_started)
    return TRUE;

  self->cloud_ctx = g_main_context_new ();
  self->start_done = FALSE;
  g_clear_error (&self->start_error);

  self->cloud_thread =
    g_thread_new ("tuya-cloud", tuya_cloud_thread_func, self);
  self->cloud_started = TRUE;

  g_mutex_lock (&self->state_mutex);
  while (!self->start_done)
    g_cond_wait (&self->start_cond, &self->state_mutex);

  if (self->start_error != NULL)
    {
      g_propagate_error (error, self->start_error);
      self->start_error = NULL;
      g_mutex_unlock (&self->state_mutex);

      g_thread_join (self->cloud_thread);
      self->cloud_thread = NULL;
      g_clear_pointer (&self->cloud_ctx, g_main_context_unref);
      self->cloud_started = FALSE;
      return FALSE;
    }
  g_mutex_unlock (&self->state_mutex);

  if (self->timer_id == 0)
    self->timer_id =
      g_timeout_add (self->opt.poll_interval_ms, stca_tuya_tick, self);

  stca_tuya_schedule_poll (self);
  LOGI ("plugin started (cloud thread; poll every %ums)",
	self->opt.poll_interval_ms);
  return TRUE;
}

static void
stca_tuya_shutdown_cloud (STCATuya * self)
{
  if (self->timer_id != 0)
    {
      g_source_remove (self->timer_id);
      self->timer_id = 0;
    }

  if (!self->cloud_started)
    return;

  if (self->cloud_ctx != NULL)
    g_main_context_invoke (self->cloud_ctx, tuya_cloud_quit, self);

  if (self->cloud_thread != NULL)
    {
      g_thread_join (self->cloud_thread);
      self->cloud_thread = NULL;
    }

  g_clear_pointer (&self->cloud_ctx, g_main_context_unref);
  self->cloud_started = FALSE;

  g_mutex_lock (&self->state_mutex);
  self->poll_queued = FALSE;
  self->poll_inflight = FALSE;
  self->poll_wanted = FALSE;
  g_mutex_unlock (&self->state_mutex);
}

static gboolean
stca_tuya_stop (STCAPlugin * plugin, GError ** error)
{
  STCATuya *self = STCA_TUYA (plugin);

  (void) error;
  stca_tuya_shutdown_cloud (self);
  LOGI ("plugin stopped");
  return TRUE;
}

static gboolean
stca_tuya_write_values (STCAPlugin * plugin, GHashTable * values,
			GError ** error)
{
  STCATuya *self = STCA_TUYA (plugin);
  TuyaWriteJob job;
  GHashTable *copy;
  GHashTableIter iter;
  gpointer k, v;

  if (!self->cloud_started || self->cloud_ctx == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "plugin not started");
      return FALSE;
    }

  copy = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  g_hash_table_iter_init (&iter, values);
  while (g_hash_table_iter_next (&iter, &k, &v))
    {
      gdouble *pv = g_new (gdouble, 1);
      *pv = *(gdouble *) v;
      g_hash_table_insert (copy, g_strdup ((const gchar *) k), pv);
    }

  memset (&job, 0, sizeof job);
  job.self = self;
  job.values = copy;
  g_mutex_init (&job.mutex);
  g_cond_init (&job.cond);

  g_main_context_invoke (self->cloud_ctx, tuya_cloud_run_write, &job);

  g_mutex_lock (&job.mutex);
  while (!job.done)
    g_cond_wait (&job.cond, &job.mutex);
  g_mutex_unlock (&job.mutex);

  g_hash_table_unref (copy);
  g_mutex_clear (&job.mutex);
  g_cond_clear (&job.cond);

  if (!job.ok)
    {
      if (job.error != NULL)
	g_propagate_error (error, job.error);
      else
	g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "write failed");
      return FALSE;
    }

  LOGI ("write_values ok (%u key(s))", g_hash_table_size (values));
  stca_tuya_schedule_poll (self);
  return TRUE;
}

static gboolean
stca_tuya_write_value (STCAPlugin * plugin, const gchar * key, gdouble value,
		       GError ** error)
{
  GHashTable *table;
  gdouble *pv;
  gboolean ok;

  table = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  pv = g_new (gdouble, 1);
  *pv = value;
  g_hash_table_insert (table, g_strdup (key), pv);
  ok = stca_tuya_write_values (plugin, table, error);
  g_hash_table_unref (table);
  return ok;
}

static void
stca_tuya_dispose (GObject * object)
{
  STCATuya *self = STCA_TUYA (object);

  stca_tuya_shutdown_cloud (self);
  tuya_options_clear (&self->opt);
  g_clear_error (&self->start_error);

  G_OBJECT_CLASS (stca_tuya_parent_class)->dispose (object);
}

static void
stca_tuya_finalize (GObject * object)
{
  STCATuya *self = STCA_TUYA (object);

  g_cond_clear (&self->start_cond);
  g_mutex_clear (&self->state_mutex);
  G_OBJECT_CLASS (stca_tuya_parent_class)->finalize (object);
}

static void
stca_tuya_class_init (STCATuyaClass * klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);
  STCAPluginClass *plugin_class = STCA_PLUGIN_CLASS (klass);

  object_class->dispose = stca_tuya_dispose;
  object_class->finalize = stca_tuya_finalize;

  plugin_class->configure = stca_tuya_configure;
  plugin_class->start = stca_tuya_start;
  plugin_class->stop = stca_tuya_stop;
  plugin_class->write_value = stca_tuya_write_value;
  plugin_class->write_values = stca_tuya_write_values;
}

static void
stca_tuya_init (STCATuya * self)
{
  tuya_options_init_defaults (&self->opt);
  self->timer_id = 0;
  self->cloud_thread = NULL;
  self->cloud_ctx = NULL;
  self->cloud_loop = NULL;
  self->cloud_started = FALSE;
  self->ctx_open = FALSE;
  self->start_done = FALSE;
  self->start_error = NULL;
  self->poll_queued = FALSE;
  self->poll_inflight = FALSE;
  self->poll_wanted = FALSE;
  g_mutex_init (&self->state_mutex);
  g_cond_init (&self->start_cond);
}

G_MODULE_EXPORT STCAPluginInfo *
stca_plugin_get_info (void)
{
  return stca_plugin_info_new ("tuya-cloud", "1.0.0");
}

G_MODULE_EXPORT GObject *
stca_plugin_create (void)
{
  return g_object_new (STCA_TYPE_TUYA, NULL);
}
