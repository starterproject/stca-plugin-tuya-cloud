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

#include "tuya.h"

#include <string.h>

void
tuya_log (GLogLevelFlags level, const char *fmt, ...)
{
  va_list ap;
  gchar *msg;

  va_start (ap, fmt);
  msg = g_strdup_vprintf (fmt, ap);
  va_end (ap);

  g_log ("tuya-cloud", level, "%s", msg);
  g_free (msg);
}

void
tuya_options_init_defaults (TuyaOptions * opt)
{
  memset (opt, 0, sizeof (*opt));
  opt->api_base = g_strdup (TUYA_DEFAULT_API_BASE);
  opt->poll_interval_ms = TUYA_DEFAULT_POLL_INTERVAL_MS;
  opt->autodiscover = TRUE;
  opt->device_allowlist = g_ptr_array_new_with_free_func (g_free);
}

void
tuya_options_clear (TuyaOptions * opt)
{
  if (opt == NULL)
    return;

  g_clear_pointer (&opt->api_base, g_free);
  g_clear_pointer (&opt->access_id, g_free);
  g_clear_pointer (&opt->access_secret, g_free);
  g_clear_pointer (&opt->device_allowlist, g_ptr_array_unref);
  memset (opt, 0, sizeof (*opt));
}

gboolean
tuya_parse_duration_ms (const char *text,
			guint64 * out_ms,
			gboolean allow_zero, GError ** error)
{
  gchar *end = NULL;
  guint64 v;
  guint64 mult = 1;

  g_return_val_if_fail (text != NULL, FALSE);
  g_return_val_if_fail (out_ms != NULL, FALSE);

  v = g_ascii_strtoull (text, &end, 10);
  if (end == text || (!allow_zero && v == 0))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
		   "invalid duration `%s'", text);
      return FALSE;
    }

  if (*end == '\0')
    {
      *out_ms = v;
      return TRUE;
    }

  if (g_strcmp0 (end, "ms") == 0)
    mult = 1;
  else if (g_strcmp0 (end, "s") == 0)
    mult = 1000;
  else if (g_strcmp0 (end, "m") == 0)
    mult = 60 * 1000;
  else if (g_strcmp0 (end, "h") == 0)
    mult = 3600 * 1000;
  else if (g_strcmp0 (end, "d") == 0)
    mult = 24 * 3600 * 1000ULL;
  else
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
		   "invalid duration suffix in `%s' (use ms, s, m, h, d)",
		   text);
      return FALSE;
    }

  if (v > G_MAXUINT64 / mult)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
		   "duration overflow in `%s'", text);
      return FALSE;
    }

  *out_ms = v * mult;
  return TRUE;
}

gchar *
tuya_hmac_sha256_hex_upper (const gchar * key, const gchar * message)
{
  GHmac *hmac;
  gchar *digest;
  gchar *upper;
  gsize i;

  g_return_val_if_fail (key != NULL, NULL);
  g_return_val_if_fail (message != NULL, NULL);

  hmac = g_hmac_new (G_CHECKSUM_SHA256, (const guchar *) key, strlen (key));
  g_hmac_update (hmac, (const guchar *) message, strlen (message));
  digest = g_strdup (g_hmac_get_string (hmac));
  g_hmac_unref (hmac);

  for (i = 0; digest[i] != '\0'; i++)
    digest[i] = g_ascii_toupper (digest[i]);

  upper = digest;
  return upper;
}

void
tuya_dp_meta_free (TuyaDpMeta * meta)
{
  if (meta == NULL)
    return;
  g_free (meta->code);
  if (meta->enum_range != NULL)
    g_ptr_array_unref (meta->enum_range);
  g_free (meta);
}

void
tuya_device_free (TuyaDevice * dev)
{
  if (dev == NULL)
    return;
  g_free (dev->id);
  g_free (dev->name);
  g_free (dev->product_id);
  if (dev->dps != NULL)
    g_hash_table_unref (dev->dps);
  g_free (dev);
}

gint
tuya_enum_index_for_string (TuyaDpMeta * meta, const gchar * s,
			    gboolean sticky)
{
  guint i;

  g_return_val_if_fail (meta != NULL, -1);
  g_return_val_if_fail (s != NULL, -1);

  if (meta->enum_range == NULL)
    meta->enum_range = g_ptr_array_new_with_free_func (g_free);

  for (i = 0; i < meta->enum_range->len; i++)
    {
      if (g_strcmp0 (g_ptr_array_index (meta->enum_range, i), s) == 0)
	return (gint) i;
    }

  if (!sticky)
    return -1;

  g_ptr_array_add (meta->enum_range, g_strdup (s));
  return (gint) (meta->enum_range->len - 1);
}

const gchar *
tuya_enum_string_for_index (const TuyaDpMeta * meta, gint index)
{
  g_return_val_if_fail (meta != NULL, NULL);
  if (meta->enum_range == NULL || index < 0
      || (guint) index >= meta->enum_range->len)
    return NULL;
  return g_ptr_array_index (meta->enum_range, (guint) index);
}
