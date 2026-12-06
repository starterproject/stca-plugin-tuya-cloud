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

#include "api.h"
#include "http.h"

#include <string.h>
#include <stdlib.h>

#include <json-glib/json-glib.h>

#define LOGI(msg...) tuya_log(G_LOG_LEVEL_INFO, msg)
#define LOGW(msg...) tuya_log(G_LOG_LEVEL_WARNING, msg)
#define LOGD(msg...) tuya_log(G_LOG_LEVEL_DEBUG, msg)

static gchar *
sha256_hex_empty (void)
{
  return g_compute_checksum_for_string (G_CHECKSUM_SHA256, "", 0);
}

static gchar *
sha256_hex_bytes (GBytes * body)
{
  gsize len = 0;
  gconstpointer data;

  if (body == NULL)
    return sha256_hex_empty ();
  data = g_bytes_get_data (body, &len);
  return g_compute_checksum_for_data (G_CHECKSUM_SHA256, data, len);
}

static gchar *
tuya_string_to_sign (const gchar * method, const gchar * path_with_query,
		     GBytes * body)
{
  gchar *content_hash = sha256_hex_bytes (body);
  gchar *sts =
    g_strdup_printf ("%s\n%s\n\n%s", method, content_hash, path_with_query);
  g_free (content_hash);
  return sts;
}

static JsonNode *
tuya_parse_json_bytes (GBytes * body, GError ** error)
{
  JsonParser *parser;
  JsonNode *root;
  gsize len = 0;
  gconstpointer data;

  if (body == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "empty response body");
      return NULL;
    }

  data = g_bytes_get_data (body, &len);
  parser = json_parser_new ();
  if (!json_parser_load_from_data (parser, data, (gssize) len, error))
    {
      g_object_unref (parser);
      return NULL;
    }

  root = json_node_copy (json_parser_get_root (parser));
  g_object_unref (parser);
  return root;
}

static gboolean
tuya_api_request (TuyaContext * ctx,
		  const gchar * method,
		  const gchar * path_with_query,
		  JsonNode * body_node, JsonNode ** out_root, GError ** error)
{
  GString *url;
  GHashTable *headers;
  GBytes *body = NULL;
  TuyaHttpResponse resp;
  JsonNode *root = NULL;
  JsonObject *obj;
  gchar *sts = NULL;
  gchar *to_sign = NULL;
  gchar *sign = NULL;
  gchar *t_str = NULL;
  gchar *nonce = NULL;
  gint64 now_ms;
  gboolean need_token;
  gboolean ok = FALSE;

  g_return_val_if_fail (ctx != NULL, FALSE);
  g_return_val_if_fail (path_with_query != NULL
			&& path_with_query[0] == '/', FALSE);

  need_token =
    !(g_strcmp0 (path_with_query, "/v1.0/token?grant_type=1") == 0);

  if (body_node != NULL)
    {
      gchar *json = json_to_string (body_node, FALSE);
      body = g_bytes_new_take (json, strlen (json));
    }

  now_ms = g_get_real_time () / 1000;
  t_str = g_strdup_printf ("%" G_GINT64_FORMAT, now_ms);
  nonce = g_uuid_string_random ();
  /* strip hyphens for a compact nonce */
  {
    gchar *p = nonce;
    gchar *w = nonce;
    while (*p)
      {
	if (*p != '-')
	  *w++ = *p;
	p++;
      }
    *w = '\0';
  }

  sts = tuya_string_to_sign (method, path_with_query, body);
  if (need_token)
    {
      if (ctx->access_token == NULL)
	{
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		       "missing access token");
	  goto out;
	}
      to_sign =
	g_strconcat (ctx->opt->access_id, ctx->access_token, t_str, nonce,
		     sts, NULL);
    }
  else
    to_sign = g_strconcat (ctx->opt->access_id, t_str, nonce, sts, NULL);

  sign = tuya_hmac_sha256_hex_upper (ctx->opt->access_secret, to_sign);

  headers = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  g_hash_table_insert (headers, g_strdup ("client_id"),
		       g_strdup (ctx->opt->access_id));
  g_hash_table_insert (headers, g_strdup ("sign"), sign);
  g_hash_table_insert (headers, g_strdup ("sign_method"),
		       g_strdup ("HMAC-SHA256"));
  g_hash_table_insert (headers, g_strdup ("t"), t_str);
  g_hash_table_insert (headers, g_strdup ("nonce"), nonce);
  g_hash_table_insert (headers, g_strdup ("lang"), g_strdup ("en"));
  if (need_token)
    g_hash_table_insert (headers, g_strdup ("access_token"),
			 g_strdup (ctx->access_token));

  /* t_str and nonce are now owned by the hash table */
  t_str = NULL;
  nonce = NULL;

  url = g_string_new (ctx->opt->api_base);
  if (url->len > 0 && url->str[url->len - 1] == '/')
    g_string_truncate (url, url->len - 1);
  g_string_append (url, path_with_query);

  memset (&resp, 0, sizeof resp);
  if (!tuya_http_request (ctx->http, method, url->str, headers, body,
			  body != NULL ? "application/json" : NULL,
			  &resp, error))
    {
      g_hash_table_unref (headers);
      g_string_free (url, TRUE);
      goto out;
    }

  g_hash_table_unref (headers);
  g_string_free (url, TRUE);

  root = tuya_parse_json_bytes (resp.body, error);
  tuya_http_response_clear (&resp);
  if (root == NULL)
    goto out;

  if (!JSON_NODE_HOLDS_OBJECT (root))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "API response is not an object");
      goto out;
    }

  obj = json_node_get_object (root);
  if (!json_object_get_boolean_member_with_default (obj, "success", FALSE))
    {
      gint code = json_object_get_int_member_with_default (obj, "code", -1);
      const gchar *msg =
	json_object_get_string_member_with_default (obj, "msg", "unknown");
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "Tuya API error code=%d msg=%s path=%s", code, msg,
		   path_with_query);
      goto out;
    }

  if (out_root != NULL)
    {
      *out_root = root;
      root = NULL;
    }
  ok = TRUE;

out:
  g_free (sts);
  g_free (to_sign);
  g_free (t_str);
  g_free (nonce);
  g_clear_pointer (&body, g_bytes_unref);
  if (root != NULL)
    json_node_unref (root);
  return ok;
}

static gboolean
tuya_api_ensure_token (TuyaContext * ctx, GError ** error)
{
  JsonNode *root = NULL;
  JsonObject *obj;
  JsonObject *result;
  gint64 expire_s;
  gint64 now = g_get_monotonic_time ();

  if (ctx->access_token != NULL
      && ctx->token_expire_monotonic_us > 0
      && now < ctx->token_expire_monotonic_us - (60 * G_USEC_PER_SEC))
    return TRUE;

  if (!tuya_api_request
      (ctx, "GET", "/v1.0/token?grant_type=1", NULL, &root, error))
    return FALSE;

  obj = json_node_get_object (root);
  result = json_object_get_object_member (obj, "result");
  if (result == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "token response missing result");
      json_node_unref (root);
      return FALSE;
    }

  g_free (ctx->access_token);
  ctx->access_token =
    g_strdup (json_object_get_string_member (result, "access_token"));
  expire_s =
    json_object_get_int_member_with_default (result, "expire_time", 7200);
  ctx->token_expire_monotonic_us =
    g_get_monotonic_time () + expire_s * G_USEC_PER_SEC;
  json_node_unref (root);

  LOGI ("access token refreshed (expire_s=%" G_GINT64_FORMAT ")", expire_s);
  return ctx->access_token != NULL && *ctx->access_token != '\0';
}

static TuyaDpKind
tuya_parse_dp_type (const gchar * type_str)
{
  if (type_str == NULL)
    return TUYA_DP_OTHER;
  if (g_ascii_strcasecmp (type_str, "Boolean") == 0
      || g_ascii_strcasecmp (type_str, "Bool") == 0)
    return TUYA_DP_BOOL;
  if (g_ascii_strcasecmp (type_str, "Integer") == 0
      || g_ascii_strcasecmp (type_str, "Float") == 0
      || g_ascii_strcasecmp (type_str, "Value") == 0)
    return TUYA_DP_NUMBER;
  if (g_ascii_strcasecmp (type_str, "Enum") == 0)
    return TUYA_DP_ENUM;
  return TUYA_DP_OTHER;
}

static void
tuya_dp_meta_append_enum_string (TuyaDpMeta * meta, const gchar * s)
{
  guint j;

  if (s == NULL || *s == '\0')
    return;
  if (meta->enum_range == NULL)
    meta->enum_range = g_ptr_array_new_with_free_func (g_free);
  for (j = 0; j < meta->enum_range->len; j++)
    {
      if (g_strcmp0 (g_ptr_array_index (meta->enum_range, j), s) == 0)
	return;
    }
  g_ptr_array_add (meta->enum_range, g_strdup (s));
}

/* Replace enum_range with the given order (authoritative, e.g. thing model). */
static void
tuya_dp_meta_set_enum_range_from_array (TuyaDpMeta * meta, JsonArray * range)
{
  guint i;

  if (range == NULL || json_array_get_length (range) == 0)
    return;

  if (meta->enum_range != NULL)
    g_ptr_array_unref (meta->enum_range);
  meta->enum_range = g_ptr_array_new_with_free_func (g_free);

  for (i = 0; i < json_array_get_length (range); i++)
    {
      const gchar *s = json_array_get_string_element (range, i);
      if (s != NULL && *s != '\0')
	g_ptr_array_add (meta->enum_range, g_strdup (s));
    }
}

static void
tuya_dp_meta_load_enum_range (TuyaDpMeta * meta, const gchar * values_json)
{
  JsonParser *parser;
  JsonNode *root;
  JsonObject *obj;
  JsonArray *range;
  guint i;

  if (values_json == NULL || *values_json == '\0')
    return;

  parser = json_parser_new ();
  if (!json_parser_load_from_data (parser, values_json, -1, NULL))
    {
      g_object_unref (parser);
      return;
    }

  root = json_parser_get_root (parser);
  if (!JSON_NODE_HOLDS_OBJECT (root))
    {
      g_object_unref (parser);
      return;
    }

  obj = json_node_get_object (root);
  if (!json_object_has_member (obj, "range"))
    {
      g_object_unref (parser);
      return;
    }

  range = json_object_get_array_member (obj, "range");
  if (range == NULL)
    {
      g_object_unref (parser);
      return;
    }

  for (i = 0; i < json_array_get_length (range); i++)
    tuya_dp_meta_append_enum_string (meta,
				     json_array_get_string_element (range,
								    i));

  g_object_unref (parser);
}

static TuyaDpMeta *
tuya_device_ensure_dp (TuyaDevice * dev, const gchar * code)
{
  TuyaDpMeta *meta;

  meta = g_hash_table_lookup (dev->dps, code);
  if (meta != NULL)
    return meta;

  meta = g_new0 (TuyaDpMeta, 1);
  meta->code = g_strdup (code);
  meta->kind = TUYA_DP_OTHER;
  meta->writable = FALSE;
  g_hash_table_insert (dev->dps, g_strdup (code), meta);
  return meta;
}

static void
tuya_ingest_spec_array (TuyaDevice * dev, JsonArray * arr,
			gboolean as_function)
{
  guint i;

  if (arr == NULL)
    return;

  for (i = 0; i < json_array_get_length (arr); i++)
    {
      JsonObject *o = json_array_get_object_element (arr, i);
      const gchar *code;
      const gchar *type_str;
      const gchar *values;
      TuyaDpMeta *meta;

      if (o == NULL)
	continue;
      code = json_object_get_string_member (o, "code");
      if (code == NULL || *code == '\0')
	continue;

      meta = tuya_device_ensure_dp (dev, code);
      type_str = json_object_get_string_member (o, "type");
      meta->kind = tuya_parse_dp_type (type_str);
      if (as_function)
	meta->writable = TRUE;

      values = json_object_get_string_member (o, "values");
      if (meta->kind == TUYA_DP_ENUM)
	tuya_dp_meta_load_enum_range (meta, values);
    }
}

static gboolean
tuya_api_load_specs (TuyaContext * ctx, TuyaDevice * dev, GError ** error)
{
  gchar *path;
  JsonNode *root = NULL;
  JsonObject *obj;
  JsonObject *result;

  path = g_strdup_printf ("/v1.0/devices/%s/specifications", dev->id);
  if (!tuya_api_request (ctx, "GET", path, NULL, &root, error))
    {
      g_free (path);
      return FALSE;
    }
  g_free (path);

  obj = json_node_get_object (root);
  result = json_object_get_object_member (obj, "result");
  if (result != NULL)
    {
      tuya_ingest_spec_array (dev,
			      json_object_get_array_member (result,
							    "functions"),
			      TRUE);
      tuya_ingest_spec_array (dev,
			      json_object_get_array_member (result, "status"),
			      FALSE);
    }

  json_node_unref (root);
  return TRUE;
}

/*
 * Thing model (/v2.0/cloud/thing/{id}/model) often has the full enum range
 * while /specifications truncates it (e.g. mode=["auto"] vs
 * ["home","auto","temporary"]). Model order is authoritative for indices.
 */
static gboolean
tuya_api_load_thing_model (TuyaContext * ctx, TuyaDevice * dev,
			   GError ** error)
{
  gchar *path;
  JsonNode *root = NULL;
  JsonObject *obj;
  JsonObject *result;
  const gchar *model_json;
  JsonParser *parser;
  JsonNode *model_root;
  JsonObject *model_obj;
  JsonArray *services;
  guint si;

  path = g_strdup_printf ("/v2.0/cloud/thing/%s/model", dev->id);
  if (!tuya_api_request (ctx, "GET", path, NULL, &root, error))
    {
      g_free (path);
      return FALSE;
    }
  g_free (path);

  obj = json_node_get_object (root);
  result = json_object_get_object_member (obj, "result");
  model_json =
    (result != NULL) ? json_object_get_string_member (result, "model") : NULL;
  if (model_json == NULL || *model_json == '\0')
    {
      json_node_unref (root);
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "thing model missing");
      return FALSE;
    }

  parser = json_parser_new ();
  if (!json_parser_load_from_data (parser, model_json, -1, error))
    {
      g_object_unref (parser);
      json_node_unref (root);
      return FALSE;
    }

  model_root = json_parser_get_root (parser);
  if (!JSON_NODE_HOLDS_OBJECT (model_root))
    {
      g_object_unref (parser);
      json_node_unref (root);
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "thing model not an object");
      return FALSE;
    }

  model_obj = json_node_get_object (model_root);
  services = json_object_get_array_member (model_obj, "services");
  if (services == NULL)
    {
      g_object_unref (parser);
      json_node_unref (root);
      return TRUE;
    }

  for (si = 0; si < json_array_get_length (services); si++)
    {
      JsonObject *svc = json_array_get_object_element (services, si);
      JsonArray *props;
      guint pi;

      if (svc == NULL)
	continue;
      props = json_object_get_array_member (svc, "properties");
      if (props == NULL)
	continue;

      for (pi = 0; pi < json_array_get_length (props); pi++)
	{
	  JsonObject *prop = json_array_get_object_element (props, pi);
	  const gchar *code;
	  const gchar *access;
	  JsonObject *type_spec;
	  const gchar *type_str;
	  TuyaDpMeta *meta;

	  if (prop == NULL)
	    continue;
	  code = json_object_get_string_member (prop, "code");
	  if (code == NULL || *code == '\0')
	    continue;

	  meta = tuya_device_ensure_dp (dev, code);
	  access = json_object_get_string_member (prop, "accessMode");
	  if (access != NULL && strchr (access, 'w') != NULL)
	    meta->writable = TRUE;

	  type_spec = json_object_get_object_member (prop, "typeSpec");
	  if (type_spec == NULL)
	    continue;

	  type_str = json_object_get_string_member (type_spec, "type");
	  if (type_str != NULL)
	    {
	      TuyaDpKind kind = tuya_parse_dp_type (type_str);
	      if (kind != TUYA_DP_OTHER)
		meta->kind = kind;
	    }

	  if (meta->kind == TUYA_DP_ENUM
	      || (type_str != NULL
		  && g_ascii_strcasecmp (type_str, "enum") == 0))
	    {
	      JsonArray *range =
		json_object_get_array_member (type_spec, "range");
	      meta->kind = TUYA_DP_ENUM;
	      /* Model range replaces incomplete /specifications enums. */
	      tuya_dp_meta_set_enum_range_from_array (meta, range);
	    }
	}
    }

  g_object_unref (parser);
  json_node_unref (root);
  return TRUE;
}

static gboolean
tuya_allowlist_contains (const TuyaOptions * opt, const gchar * id)
{
  guint i;

  if (opt->device_allowlist == NULL || opt->device_allowlist->len == 0)
    return TRUE;
  for (i = 0; i < opt->device_allowlist->len; i++)
    {
      if (g_strcmp0 (g_ptr_array_index (opt->device_allowlist, i), id) == 0)
	return TRUE;
    }
  return FALSE;
}

static TuyaDevice *
tuya_context_add_device (TuyaContext * ctx,
			 const gchar * id,
			 const gchar * name,
			 const gchar * product_id, gboolean online)
{
  TuyaDevice *dev;

  if (id == NULL || *id == '\0')
    return NULL;
  if (!tuya_allowlist_contains (ctx->opt, id))
    return NULL;

  dev = g_hash_table_lookup (ctx->devices_by_id, id);
  if (dev != NULL)
    {
      if (name != NULL)
	{
	  g_free (dev->name);
	  dev->name = g_strdup (name);
	}
      if (product_id != NULL)
	{
	  g_free (dev->product_id);
	  dev->product_id = g_strdup (product_id);
	}
      dev->online = online;
      return dev;
    }

  dev = g_new0 (TuyaDevice, 1);
  dev->id = g_strdup (id);
  dev->name = g_strdup (name != NULL ? name : id);
  dev->product_id = g_strdup (product_id != NULL ? product_id : "");
  dev->online = online;
  dev->dps = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
				    (GDestroyNotify) tuya_dp_meta_free);
  g_ptr_array_add (ctx->devices, dev);
  g_hash_table_insert (ctx->devices_by_id, dev->id, dev);
  return dev;
}

static gboolean
tuya_api_discover (TuyaContext * ctx, GError ** error)
{
  gchar *last_id = NULL;
  gboolean more = TRUE;

  /* Explicit allowlist without autodiscover: register ids only. */
  if (!ctx->opt->autodiscover
      && ctx->opt->device_allowlist != NULL
      && ctx->opt->device_allowlist->len > 0)
    {
      guint i;
      for (i = 0; i < ctx->opt->device_allowlist->len; i++)
	{
	  const gchar *id = g_ptr_array_index (ctx->opt->device_allowlist, i);
	  tuya_context_add_device (ctx, id, id, NULL, FALSE);
	}
      return TRUE;
    }

  while (more)
    {
      gchar *path;
      JsonNode *root = NULL;
      JsonObject *obj;
      JsonArray *arr;
      guint i;
      gchar *new_last = NULL;

      if (last_id != NULL)
	path =
	  g_strdup_printf ("/v2.0/cloud/thing/device?page_size=20&last_id=%s",
			   last_id);
      else
	path = g_strdup ("/v2.0/cloud/thing/device?page_size=20");

      if (!tuya_api_request (ctx, "GET", path, NULL, &root, error))
	{
	  g_free (path);
	  g_free (last_id);
	  return FALSE;
	}
      g_free (path);

      obj = json_node_get_object (root);
      arr = json_object_get_array_member (obj, "result");
      if (arr == NULL || json_array_get_length (arr) == 0)
	{
	  more = FALSE;
	}
      else
	{
	  for (i = 0; i < json_array_get_length (arr); i++)
	    {
	      JsonObject *d = json_array_get_object_element (arr, i);
	      const gchar *id;
	      const gchar *name;
	      const gchar *product_id;
	      gboolean online;

	      if (d == NULL)
		continue;
	      id = json_object_get_string_member (d, "id");
	      name = json_object_get_string_member (d, "name");
	      if (name == NULL || *name == '\0')
		name = json_object_get_string_member (d, "customName");
	      product_id = json_object_get_string_member (d, "productId");
	      online =
		json_object_get_boolean_member_with_default (d, "isOnline",
							     FALSE);
	      tuya_context_add_device (ctx, id, name, product_id, online);
	      g_free (new_last);
	      new_last = g_strdup (id);
	    }

	  if (json_array_get_length (arr) < 20)
	    more = FALSE;
	}

      json_node_unref (root);
      g_free (last_id);
      last_id = new_last;
      if (last_id == NULL)
	more = FALSE;
    }

  g_free (last_id);
  LOGI ("discovered %u device(s)", ctx->devices->len);
  return TRUE;
}

static gboolean
tuya_json_value_to_double (TuyaDpMeta * meta, JsonNode * node, gdouble * out,
			   GError ** error)
{
  GType type;

  g_return_val_if_fail (out != NULL, FALSE);
  if (node == NULL || JSON_NODE_HOLDS_NULL (node))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
		   "null DP value");
      return FALSE;
    }

  type = json_node_get_value_type (node);

  /* wk thermostats: work_state is heating call (heating/open vs stop/close), not
   * power. Normalize to 0/1 — status batch often omits this DP; shadow has it. */
  if (type == G_TYPE_STRING
      && meta != NULL && g_strcmp0 (meta->code, "work_state") == 0)
    {
      const gchar *s = json_node_get_string (node);
      gboolean off = (s == NULL
		      || g_ascii_strcasecmp (s, "stop") == 0
		      || g_ascii_strcasecmp (s, "close") == 0
		      || g_ascii_strcasecmp (s, "closed") == 0
		      || g_ascii_strcasecmp (s, "idle") == 0);

      *out = off ? 0.0 : 1.0;
      meta->kind = TUYA_DP_BOOL;
      return TRUE;
    }

  if (meta != NULL && meta->kind == TUYA_DP_ENUM)
    {
      if (type == G_TYPE_STRING)
	{
	  const gchar *s = json_node_get_string (node);
	  gint idx = tuya_enum_index_for_string (meta, s, TRUE);
	  if (idx < 0)
	    {
	      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
			   "enum `%s' unmapped for %s", s, meta->code);
	      return FALSE;
	    }
	  *out = (gdouble) idx;
	  return TRUE;
	}
      if (type == G_TYPE_INT64 || type == G_TYPE_DOUBLE)
	{
	  *out = json_node_get_double (node);
	  return TRUE;
	}
    }

  if (type == G_TYPE_BOOLEAN)
    {
      *out = json_node_get_boolean (node) ? 1.0 : 0.0;
      if (meta != NULL && meta->kind == TUYA_DP_OTHER)
	meta->kind = TUYA_DP_BOOL;
      return TRUE;
    }

  if (type == G_TYPE_INT64 || type == G_TYPE_DOUBLE)
    {
      *out = json_node_get_double (node);
      if (meta != NULL && meta->kind == TUYA_DP_OTHER)
	meta->kind = TUYA_DP_NUMBER;
      return TRUE;
    }

  if (type == G_TYPE_STRING)
    {
      const gchar *s = json_node_get_string (node);
      gchar *end = NULL;
      gdouble v;

      /* Prefer enum sticky if meta is enum/other and non-numeric. */
      if (meta != NULL
	  && (meta->kind == TUYA_DP_ENUM || meta->kind == TUYA_DP_OTHER)
	  && s != NULL)
	{
	  v = g_ascii_strtod (s, &end);
	  if (end == s || (end != NULL && *end != '\0'))
	    {
	      gint idx;
	      if (meta->kind == TUYA_DP_OTHER)
		meta->kind = TUYA_DP_ENUM;
	      idx = tuya_enum_index_for_string (meta, s, TRUE);
	      *out = (gdouble) idx;
	      return TRUE;
	    }
	  *out = v;
	  if (meta->kind == TUYA_DP_OTHER)
	    meta->kind = TUYA_DP_NUMBER;
	  return TRUE;
	}

      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
		   "unsupported string DP `%s'", s != NULL ? s : "");
      return FALSE;
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
	       "unsupported JSON DP type");
  return FALSE;
}

static gboolean
tuya_split_key (const gchar * key, gchar ** device_id, gchar ** code,
		GError ** error)
{
  const gchar *dot;

  if (key == NULL || *key == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		   "empty key");
      return FALSE;
    }

  /* Colon separator: JSON keys stay flat for STCS json-writer (dots nest). */
  dot = strchr (key, ':');
  if (dot == NULL || dot == key || *(dot + 1) == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		   "key `%s' must be device_id:code", key);
      return FALSE;
    }

  *device_id = g_strndup (key, (gsize) (dot - key));
  *code = g_strdup (dot + 1);
  return TRUE;
}

static JsonNode *
tuya_encode_command_value (TuyaDpMeta * meta, gdouble value, GError ** error)
{
  JsonNode *node;

  if (meta == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED, "unknown DP meta");
      return NULL;
    }

  node = json_node_alloc ();

  switch (meta->kind)
    {
    case TUYA_DP_BOOL:
      json_node_init_boolean (node, value != 0.0);
      break;
    case TUYA_DP_NUMBER:
      if (value == (gdouble) (gint64) value)
	json_node_init_int (node, (gint64) value);
      else
	json_node_init_double (node, value);
      break;
    case TUYA_DP_ENUM:
      {
	gint idx = (gint) value;
	const gchar *s;

	if ((gdouble) idx != value)
	  {
	    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
			 "enum write for `%s' requires integer index",
			 meta->code);
	    json_node_free (node);
	    return NULL;
	  }
	s = tuya_enum_string_for_index (meta, idx);
	if (s == NULL)
	  {
	    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
			 "enum index %d out of range for `%s'", idx,
			 meta->code);
	    json_node_free (node);
	    return NULL;
	  }
	json_node_init_string (node, s);
      }
      break;
    default:
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
		   "DP `%s' is not writable as a numeric value", meta->code);
      json_node_free (node);
      return NULL;
    }

  return node;
}

static gboolean
tuya_api_send_commands (TuyaContext * ctx,
			const gchar * device_id,
			JsonArray * commands, GError ** error)
{
  gchar *path;
  JsonNode *body;
  JsonNode *root = NULL;
  JsonObject *obj;
  gboolean ok;

  path = g_strdup_printf ("/v1.0/devices/%s/commands", device_id);
  obj = json_object_new ();
  json_object_set_array_member (obj, "commands", json_array_ref (commands));
  body = json_node_new (JSON_NODE_OBJECT);
  json_node_take_object (body, obj);

  ok = tuya_api_request (ctx, "POST", path, body, &root, error);
  g_free (path);
  json_node_unref (body);
  if (root != NULL)
    json_node_unref (root);
  return ok;
}

static void
tuya_api_put_dp (TuyaDevice * dev, const gchar * code, JsonNode * val_node,
		 GHashTable * out)
{
  TuyaDpMeta *meta;
  gdouble num = 0;
  GError *local = NULL;
  gchar *key;
  guint access;

  if (dev == NULL || code == NULL || out == NULL)
    return;

  meta = tuya_device_ensure_dp (dev, code);
  if (!tuya_json_value_to_double (meta, val_node, &num, &local))
    {
      LOGD ("skip %s:%s: %s", dev->id, code,
	    local != NULL ? local->message : "?");
      g_clear_error (&local);
      return;
    }

  access = STCA_ACCESS_READ;
  if (meta->writable)
    access |= STCA_ACCESS_WRITE;

  key = g_strdup_printf ("%s:%s", dev->id, code);
  g_hash_table_replace (out, key, stca_value_new (num, access));
}

static gboolean
tuya_api_batch_status (TuyaContext * ctx, GPtrArray * ids, GHashTable * out,
		       GError ** error)
{
  GString *path;
  JsonNode *root = NULL;
  JsonObject *obj;
  JsonArray *arr;
  guint i;

  if (ids->len == 0)
    return TRUE;

  path = g_string_new ("/v1.0/iot-03/devices/status?device_ids=");
  for (i = 0; i < ids->len; i++)
    {
      if (i > 0)
	g_string_append_c (path, ',');
      g_string_append (path, (const gchar *) g_ptr_array_index (ids, i));
    }

  if (!tuya_api_request (ctx, "GET", path->str, NULL, &root, error))
    {
      g_string_free (path, TRUE);
      return FALSE;
    }
  g_string_free (path, TRUE);

  obj = json_node_get_object (root);
  arr = json_object_get_array_member (obj, "result");
  if (arr != NULL)
    {
      for (i = 0; i < json_array_get_length (arr); i++)
	{
	  JsonObject *d = json_array_get_object_element (arr, i);
	  const gchar *id;
	  JsonArray *status;
	  TuyaDevice *dev;
	  guint j;
	  gchar *online_key;

	  if (d == NULL)
	    continue;
	  id = json_object_get_string_member (d, "id");
	  if (id == NULL)
	    continue;
	  dev = g_hash_table_lookup (ctx->devices_by_id, id);
	  if (dev == NULL)
	    continue;

	  online_key = g_strdup_printf ("%s:online", id);
	  g_hash_table_replace (out, online_key,
				stca_value_new (dev->online ? 1.0 : 0.0,
						STCA_ACCESS_READ));

	  status = json_object_get_array_member (d, "status");
	  if (status == NULL)
	    continue;

	  for (j = 0; j < json_array_get_length (status); j++)
	    {
	      JsonObject *st = json_array_get_object_element (status, j);
	      const gchar *code;
	      JsonNode *val_node;

	      if (st == NULL)
		continue;
	      code = json_object_get_string_member (st, "code");
	      if (code == NULL)
		continue;
	      val_node = json_object_get_member (st, "value");
	      tuya_api_put_dp (dev, code, val_node, out);
	    }
	}
    }

  json_node_unref (root);
  return TRUE;
}

/* Shadow carries read-only DPs (e.g. work_state) missing from /devices/status. */
static gboolean
tuya_api_device_shadow (TuyaContext * ctx, TuyaDevice * dev, GHashTable * out,
			GError ** error)
{
  gchar *path;
  JsonNode *root = NULL;
  JsonObject *obj;
  JsonObject *result;
  JsonArray *props;
  guint i;

  g_return_val_if_fail (dev != NULL, FALSE);
  g_return_val_if_fail (dev->id != NULL, FALSE);

  path = g_strdup_printf ("/v2.0/cloud/thing/%s/shadow/properties", dev->id);
  if (!tuya_api_request (ctx, "GET", path, NULL, &root, error))
    {
      g_free (path);
      return FALSE;
    }
  g_free (path);

  obj = json_node_get_object (root);
  result = json_object_get_object_member (obj, "result");
  props =
    (result != NULL) ? json_object_get_array_member (result,
						     "properties") : NULL;
  if (props != NULL)
    {
      for (i = 0; i < json_array_get_length (props); i++)
	{
	  JsonObject *p = json_array_get_object_element (props, i);
	  const gchar *code;

	  if (p == NULL)
	    continue;
	  code = json_object_get_string_member (p, "code");
	  if (code == NULL)
	    continue;
	  tuya_api_put_dp (dev, code, json_object_get_member (p, "value"),
			   out);
	}
    }

  json_node_unref (root);
  return TRUE;
}

gboolean
tuya_context_open (TuyaContext * ctx, const TuyaOptions * opt,
		   GError ** error)
{
  guint i;

  g_return_val_if_fail (ctx != NULL, FALSE);
  g_return_val_if_fail (opt != NULL, FALSE);

  memset (ctx, 0, sizeof (*ctx));
  ctx->opt = opt;
  ctx->http = tuya_http_new (error);
  if (ctx->http == NULL)
    return FALSE;

  ctx->devices =
    g_ptr_array_new_with_free_func ((GDestroyNotify) tuya_device_free);
  ctx->devices_by_id = g_hash_table_new (g_str_hash, g_str_equal);

  if (!tuya_api_ensure_token (ctx, error))
    {
      tuya_context_close (ctx);
      return FALSE;
    }

  if (!tuya_api_discover (ctx, error))
    {
      tuya_context_close (ctx);
      return FALSE;
    }

  if (ctx->devices->len == 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
		   "no Tuya devices discovered (check project link / allowlist)");
      tuya_context_close (ctx);
      return FALSE;
    }

  for (i = 0; i < ctx->devices->len; i++)
    {
      TuyaDevice *dev = g_ptr_array_index (ctx->devices, i);
      GError *local = NULL;

      if (!tuya_api_load_specs (ctx, dev, &local))
	{
	  LOGW ("specifications for %s failed: %s",
		dev->id, local != NULL ? local->message : "?");
	  g_clear_error (&local);
	}

      if (!tuya_api_load_thing_model (ctx, dev, &local))
	{
	  LOGW ("thing model for %s failed: %s",
		dev->id, local != NULL ? local->message : "?");
	  g_clear_error (&local);
	}
    }

  return TRUE;
}

void
tuya_context_close (TuyaContext * ctx)
{
  if (ctx == NULL)
    return;

  g_clear_pointer (&ctx->access_token, g_free);
  g_clear_pointer (&ctx->devices_by_id, g_hash_table_unref);
  g_clear_pointer (&ctx->devices, g_ptr_array_unref);
  g_clear_pointer (&ctx->http, tuya_http_free);
  ctx->opt = NULL;
  ctx->token_expire_monotonic_us = 0;
}

gboolean
tuya_api_poll (TuyaContext * ctx, GHashTable * out, GError ** error)
{
  GPtrArray *chunk;
  guint i;

  g_return_val_if_fail (ctx != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  if (!tuya_api_ensure_token (ctx, error))
    return FALSE;

  chunk = g_ptr_array_new ();
  for (i = 0; i < ctx->devices->len; i++)
    {
      TuyaDevice *dev = g_ptr_array_index (ctx->devices, i);
      g_ptr_array_add (chunk, dev->id);
      if (chunk->len >= TUYA_STATUS_BATCH_MAX || i + 1 == ctx->devices->len)
	{
	  if (!tuya_api_batch_status (ctx, chunk, out, error))
	    {
	      g_ptr_array_unref (chunk);
	      return FALSE;
	    }
	  g_ptr_array_set_size (chunk, 0);
	}
    }
  g_ptr_array_unref (chunk);

  for (i = 0; i < ctx->devices->len; i++)
    {
      TuyaDevice *dev = g_ptr_array_index (ctx->devices, i);
      GError *local = NULL;

      if (!tuya_api_device_shadow (ctx, dev, out, &local))
	{
	  LOGW ("shadow %s: %s",
		dev->id != NULL ? dev->id : "?",
		local != NULL ? local->message : "failed");
	  g_clear_error (&local);
	}
    }

  return TRUE;
}

gboolean
tuya_api_key_is_writable (TuyaContext * ctx, const gchar * key)
{
  gchar *device_id = NULL;
  gchar *code = NULL;
  TuyaDevice *dev;
  TuyaDpMeta *meta;
  gboolean ok = FALSE;

  if (ctx == NULL || key == NULL)
    return FALSE;
  if (!tuya_split_key (key, &device_id, &code, NULL))
    return FALSE;

  if (g_strcmp0 (code, "online") == 0)
    {
      g_free (device_id);
      g_free (code);
      return FALSE;
    }

  dev = g_hash_table_lookup (ctx->devices_by_id, device_id);
  if (dev != NULL)
    {
      meta = g_hash_table_lookup (dev->dps, code);
      ok = meta != NULL && meta->writable;
    }

  g_free (device_id);
  g_free (code);
  return ok;
}

gboolean
tuya_api_set_value (TuyaContext * ctx,
		    const gchar * key, gdouble value, GError ** error)
{
  GHashTable *table;
  gdouble *pv;
  gboolean ok;

  table = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  pv = g_new (gdouble, 1);
  *pv = value;
  g_hash_table_insert (table, g_strdup (key), pv);
  ok = tuya_api_set_values (ctx, table, error);
  g_hash_table_unref (table);
  return ok;
}

gboolean
tuya_api_set_values (TuyaContext * ctx, GHashTable * values, GError ** error)
{
  /* device_id → JsonArray* commands */
  GHashTable *by_dev;
  GHashTableIter iter;
  gpointer k, v;

  g_return_val_if_fail (ctx != NULL, FALSE);
  g_return_val_if_fail (values != NULL, FALSE);

  if (!tuya_api_ensure_token (ctx, error))
    return FALSE;

  by_dev = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
				  (GDestroyNotify) json_array_unref);

  g_hash_table_iter_init (&iter, values);
  while (g_hash_table_iter_next (&iter, &k, &v))
    {
      const gchar *key = k;
      gdouble value = *(gdouble *) v;
      gchar *device_id = NULL;
      gchar *code = NULL;
      TuyaDevice *dev;
      TuyaDpMeta *meta;
      JsonArray *cmds;
      JsonObject *cmd;
      JsonNode *val_node;

      if (!tuya_split_key (key, &device_id, &code, error))
	{
	  g_hash_table_unref (by_dev);
	  return FALSE;
	}

      if (g_strcmp0 (code, "online") == 0)
	{
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
		       "key `%s' is read-only", key);
	  g_free (device_id);
	  g_free (code);
	  g_hash_table_unref (by_dev);
	  return FALSE;
	}

      dev = g_hash_table_lookup (ctx->devices_by_id, device_id);
      if (dev == NULL)
	{
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
		       "unknown device in key `%s'", key);
	  g_free (device_id);
	  g_free (code);
	  g_hash_table_unref (by_dev);
	  return FALSE;
	}

      meta = g_hash_table_lookup (dev->dps, code);
      if (meta == NULL || !meta->writable)
	{
	  g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
		       "key `%s' is not writable", key);
	  g_free (device_id);
	  g_free (code);
	  g_hash_table_unref (by_dev);
	  return FALSE;
	}

      val_node = tuya_encode_command_value (meta, value, error);
      if (val_node == NULL)
	{
	  g_free (device_id);
	  g_free (code);
	  g_hash_table_unref (by_dev);
	  return FALSE;
	}

      cmds = g_hash_table_lookup (by_dev, device_id);
      if (cmds == NULL)
	{
	  cmds = json_array_new ();
	  g_hash_table_insert (by_dev, g_strdup (device_id), cmds);
	}

      cmd = json_object_new ();
      json_object_set_string_member (cmd, "code", code);
      json_object_set_member (cmd, "value", val_node);
      json_array_add_object_element (cmds, cmd);

      g_free (device_id);
      g_free (code);
    }

  g_hash_table_iter_init (&iter, by_dev);
  while (g_hash_table_iter_next (&iter, &k, &v))
    {
      if (!tuya_api_send_commands
	  (ctx, (const gchar *) k, (JsonArray *) v, error))
	{
	  g_hash_table_unref (by_dev);
	  return FALSE;
	}
    }

  g_hash_table_unref (by_dev);
  return TRUE;
}
