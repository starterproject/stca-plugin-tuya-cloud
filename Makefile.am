#
# stca-plugin-tuya-cloud - Makefile.am
#
# Copyright (C) 2026 Christian Brunello <brncrs@gmail.com>

ACLOCAL_AMFLAGS = -I m4

SUBDIRS = . test doc

plugindir = $(libdir)/starter/configurable-adapter/plugins
plugin_LTLIBRARIES = tuya-cloud.la
noinst_LTLIBRARIES = libtuyacore.la

libtuyacore_la_SOURCES = util.c
libtuyacore_la_CPPFLAGS = $(AM_CPPFLAGS) $(PLUGIN_CFLAGS) -I$(srcdir)
libtuyacore_la_LIBADD = $(PLUGIN_LIBS)

tuya_cloud_la_SOURCES = \
	plugin.c \
	http.c \
	api.c

noinst_HEADERS = \
	tuya.h \
	api.h \
	http.h

tuya_cloud_la_CPPFLAGS = \
	$(AM_CPPFLAGS) $(PLUGIN_CFLAGS) \
	-I$(srcdir)

if HAVE_LIBSOUP_3
tuya_cloud_la_CPPFLAGS += -DHAVE_LIBSOUP_3
libtuyacore_la_CPPFLAGS += -DHAVE_LIBSOUP_3
endif

tuya_cloud_la_LIBADD = libtuyacore.la $(PLUGIN_LIBS)
tuya_cloud_la_LDFLAGS = -module -avoid-version -no-undefined

exampledir = $(datadir)/starter/configurable-adapter/examples/tuya-cloud
dist_example_DATA = examples/tuya-cloud.stca.xml

EXTRA_DIST = README NEWS TODO ChangeLog COPYING COPYING.LESSER AUTHORS

.PHONY: doc
doc:
	$(MAKE) $(AM_MAKEFLAGS) -C doc pdf
