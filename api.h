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

#ifndef TUYA_API_H
#define TUYA_API_H

#include "tuya.h"
#include "starter/configurable-adapter/plugin.h"

G_BEGIN_DECLS
  gboolean tuya_context_open (TuyaContext * ctx, const TuyaOptions * opt,
			      GError ** error);
void tuya_context_close (TuyaContext * ctx);

/* Poll all known devices (batch status) into key → STCAValue*. */
gboolean tuya_api_poll (TuyaContext * ctx, GHashTable * out, GError ** error);

gboolean tuya_api_set_value (TuyaContext * ctx,
			     const gchar * key,
			     gdouble value, GError ** error);

/* keys gchar*, values gdouble* — groups commands per device. */
gboolean tuya_api_set_values (TuyaContext * ctx, GHashTable * values,
			      GError ** error);

gboolean tuya_api_key_is_writable (TuyaContext * ctx, const gchar * key);

G_END_DECLS
#endif /* TUYA_API_H */
