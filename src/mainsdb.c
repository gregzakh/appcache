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
    _Check_status_(RegQueryValueEx(hndl, L"CacheMainSdb", NULL, &type, NULL, &size));

    if (type != REG_BINARY || size < 4) {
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

    _Check_status_(RegQueryValueEx(hndl, L"CacheMainSdb", NULL, NULL, buf, &size));

    uint32_t pos = 1, ofs = 0;
    while (ofs + sizeof(SHIM_ENTRY_HEAD) <= size) {
        PSHIM_ENTRY_HEAD seh = (PSHIM_ENTRY_HEAD)&buf[ofs];
        if (memcmp(seh->Magic, "10ts", 4) != 0) break;

        log("[%4u] %.*ws", pos, (int32_t)(seh->PathLength / sizeof(wchar_t)), seh->Path);

        ofs += PRECEDING_IN_BYTES + seh->EntrySize;
        pos++;
    }

cleanup:
    if (buf) free(buf);
    if (hndl) _Ok_(RegCloseKey(hndl));

    return ecode;
}