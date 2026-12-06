#
# stca-plugin-tuya-cloud - test/Makefile.am
#
# Copyright (C) 2026 Christian Brunello <brncrs@gmail.com>

AM_CPPFLAGS = -I$(top_srcdir) $(PLUGIN_CFLAGS)
AM_LDFLAGS = $(PLUGIN_LIBS)

TESTS = test-util
check_PROGRAMS = $(TESTS)

test_util_SOURCES = test-util.c
test_util_LDADD = $(top_builddir)/libtuyacore.la $(AM_LDFLAGS)
