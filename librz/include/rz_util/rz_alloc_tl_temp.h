// SPDX-FileCopyrightText: 2026 <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_ALLOC_TL_TEMP_H
#define RZ_ALLOC_TL_TEMP_H

#if defined(__GNUC__) || defined(__clang__)
#define RZ_ALLOC_TH_LOCAL __thread
#elif defined(_MSC_VER)
#define RZ_ALLOC_TH_LOCAL __declspec(thread)
#else
// TODO: dynamic
#error "RZ_ALLOC_TH_LOCAL: thread-local storage not supported for this compiler"
#endif

#endif // RZ_ALLOC_TL_TEMP_H
