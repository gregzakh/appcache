#include <stdlib.h>
#include <locale.h>
#include "scheme.h"

int32_t wmain(void) {
    _wsetlocale(LC_CTYPE, L"");
    enable_ansi_escape();

    HKEY hndl = NULL;
    uint8_t *buf = NULL;
    DWORD ecode = ERROR_SUCCESS, type = 0, size = 0;

    _Check_status_(RegOpenKeyEx(HKEY_LOCAL_MACHINE, AppCompatCache, 0, KEY_QUERY_VALUE, &hndl));
    _Check_status_(RegQueryValueEx(hndl, L"SdbTime", NULL, &type, NULL, &size));

    if (type != REG_BINARY || (size % sizeof(FILETIME)) != 0) {
        ecode = ERROR_DATATYPE_MISMATCH;
        get_last_error(ecode);
        goto cleanup;
    }

    buf = (uint8_t *)malloc(size);
    if (!buf) {
        ecode = ERROR_OUTOFMEMORY;
        get_last_error(ecode);
        goto cleanup;
    }

    _Check_status_(RegQueryValueEx(hndl, L"SdbTime", NULL, NULL, buf, &size));

    char tm[24];
    const FILETIME *times = (const FILETIME *)buf;
    size_t count = size / sizeof(FILETIME);

    for (size_t i = 0; i < count; i++) {
        memset(tm, 0, len(tm));
        log("[%2zu] %s", i + 1, ft_to_tm(times[i], tm, len(tm)));
    }

cleanup:
    if (buf) free(buf);
    if (hndl) _Ok_(RegCloseKey(hndl));

    return ecode;
}