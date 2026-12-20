/*
 * locale_support.h - locale.library catalog support for AmiWG.
 *
 * AmiWG's translatable strings live in catalogs/AmiWG.cd; the C ids and
 * built-in English defaults are generated from it into amiwg_strings.h.
 *
 * Without locale.library or a catalog for the user's language, GS()
 * returns the built-in English strings.
 */

#ifndef LOCALE_SUPPORT_H
#define LOCALE_SUPPORT_H

#include <exec/types.h>
#include "amiwg_strings.h"

/* Open locale.library (v38+) and the AmiWG.catalog for the user's
 * preferred language.  No-op when locale.library is unavailable. */
void LocaleOpen(void);
void LocaleClose(void);

/* Localized string for message id `id`, or the built-in English default
 * when no catalog/locale is available.  Never returns NULL. */
CONST_STRPTR GetWGString(LONG id);

/* Convenience wrapper for call sites.  The cast keeps the many char* /
 * const char* / STRPTR call sites warning-free under this build's flags. */
#define GS(id) ((char *)GetWGString(id))

#endif /* LOCALE_SUPPORT_H */
