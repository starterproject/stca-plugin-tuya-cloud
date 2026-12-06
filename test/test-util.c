/*
 * stca-plugin-tuya-cloud - test-util.c
 *
 * Unit tests for duration, HMAC, and enum helpers.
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

#include <glib.h>
#include <gio/gio.h>

#include "tuya.h"

static void
test_parse_duration (void)
{
  guint64 ms = 0;
  GError *error = NULL;

  g_assert_true (tuya_parse_duration_ms ("120s", &ms, FALSE, &error));
  g_assert_cmpuint (ms, ==, 120000);

  g_assert_true (tuya_parse_duration_ms ("500ms", &ms, FALSE, &error));
  g_assert_cmpuint (ms, ==, 500);

  g_assert_false (tuya_parse_duration_ms ("bad", &ms, FALSE, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  g_clear_error (&error);
}

static void
test_hmac_sha256 (void)
{
  gchar *hex;

  /* RFC 4231 test case 1 (truncated to 32-byte key of 0x0b). */
  hex = tuya_hmac_sha256_hex_upper ("key", "The quick brown fox jumps over the lazy dog");
  g_assert_nonnull (hex);
  g_assert_cmpstr (hex, ==,
		   "F7BC83F430538424B13298E6AA6FB143EF4D59A14946175997479DBC2D1A3CD8");
  g_free (hex);
}

static void
test_enum_sticky (void)
{
  TuyaDpMeta *meta;
  gint idx;

  meta = g_new0 (TuyaDpMeta, 1);
  meta->code = g_strdup ("mode");
  meta->kind = TUYA_DP_ENUM;
  meta->enum_range = g_ptr_array_new_with_free_func (g_free);
  g_ptr_array_add (meta->enum_range, g_strdup ("auto"));
  g_ptr_array_add (meta->enum_range, g_strdup ("home"));

  g_assert_cmpint (tuya_enum_index_for_string (meta, "auto", FALSE), ==, 0);
  g_assert_cmpint (tuya_enum_index_for_string (meta, "home", FALSE), ==, 1);
  g_assert_cmpint (tuya_enum_index_for_string (meta, "temporary", FALSE),
		   ==, -1);

  idx = tuya_enum_index_for_string (meta, "temporary", TRUE);
  g_assert_cmpint (idx, ==, 2);
  g_assert_cmpstr (tuya_enum_string_for_index (meta, 2), ==, "temporary");

  tuya_dp_meta_free (meta);
}

static void
test_options_defaults (void)
{
  TuyaOptions opt;

  tuya_options_init_defaults (&opt);
  g_assert_cmpstr (opt.api_base, ==, TUYA_DEFAULT_API_BASE);
  g_assert_cmpuint (opt.poll_interval_ms, ==, TUYA_DEFAULT_POLL_INTERVAL_MS);
  g_assert_true (opt.autodiscover);
  tuya_options_clear (&opt);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/tuya/util/parse-duration", test_parse_duration);
  g_test_add_func ("/tuya/util/hmac-sha256", test_hmac_sha256);
  g_test_add_func ("/tuya/util/enum-sticky", test_enum_sticky);
  g_test_add_func ("/tuya/util/options-defaults", test_options_defaults);
  return g_test_run ();
}
