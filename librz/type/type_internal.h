// SPDX-FileCopyrightText: 2026 Rizin Contributors
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_TYPE_INTERNAL_H
#define RZ_TYPE_INTERNAL_H

#include <rz_type.h>

RZ_IPI void rz_type_parser_set_typedb(RZ_NONNULL RzTypeParser *parser, RZ_NULLABLE RzTypeDB *typedb);
RZ_IPI bool types_load_formats_sdb(RZ_NONNULL Sdb *db, RZ_NONNULL RzTypeDB *typedb);
RZ_IPI bool rz_type_db_load_formats_sdb(RZ_NONNULL RzTypeDB *typedb, RZ_NONNULL const char *path);

#endif
