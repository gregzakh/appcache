#include <stdlib.h>
#include <locale.h>
#include "scheme.h"

void hexdump(const uint8_t *p, size_t n, size_t ofs, const char *space) {
    for (size_t i = 0; i < n; i += 16) {
        add("%s\033[36;1m%08zX\033[0m  ", space, ofs);
        size_t k = (n - i < 16) ? n - i : 16;
        for (size_t j = 0; j < 16; j++) {
            if (j < k)
                add("\033[36m%02X\033[0m ", p[i + j]);
            else
                add(X3);
            
            if (j == 7) add(X);
        }
        add(" |");
        for (size_t j = 0; j < k; j++) {
            uint8_t c = p[i + j];
            add("\033[1;97m%c\033[0m", (c >= 0x20 && c < 0x7F) ? c : '.');
        }
        add("|\n");
        ofs += 16;
    }
}

int32_t wmain(void) {
    _wsetlocale(LC_CTYPE, L"");
    enable_ansi_escape();

    HKEY hndl = NULL;
    wchar_t *name = NULL;
    uint8_t *data = NULL;
    FILETIME ft = { 0 };
    char tm[24];
    DWORD ecode = ERROR_SUCCESS, vals = 0, max_name = 0, max_data = 0;

    _Check_status_(RegOpenKeyEx(HKEY_CURRENT_USER, AppCompatFlags, 0, KEY_QUERY_VALUE, &hndl));
    _Check_status_(RegQueryInfoKey(
        hndl, NULL, NULL, NULL, NULL, NULL, NULL, &vals, &max_name, &max_data, NULL, &ft
    ));

    ft_to_tm(ft, tm, len(tm));
    log("Last access time: %s", tm);

    name = (wchar_t *)malloc((max_name + 1) * sizeof(wchar_t));
    data = (uint8_t *)malloc(max_data);
    if (!name || !data) {
        ecode = ERROR_OUTOFMEMORY;
        get_last_error(ecode);
        goto cleanup;
    }

    for (DWORD i = 0; i < vals; i++) {
        DWORD nlen = max_name + 1, dlen = max_data, type = 0;

        ecode = RegEnumValue(hndl, i, name, &nlen, NULL, &type, data, &dlen);
        if (ecode != ERROR_SUCCESS) continue;

        log("\033[1;96m[%4lu]\033[0m %ws", i + 1, name);
        if (type != REG_BINARY || dlen < sizeof(PCA_STORE_ENTRY)) {
            log("%sUnexpected type (%lu) or small buffer (%lu)", X3, type, dlen);
            continue;
        }

        PPCA_STORE_ENTRY entry = (PPCA_STORE_ENTRY)data;
        if (memcmp(entry->Magic, "SACP", 4) != 0) {
            log("%sUnexpected signature", X3);
            continue;
        }

        log("%sSize       : 0x%08X (%u)", X3, entry->FileSize, entry->FileSize);
        log("%sShim flags : 0x%016llX", X3, entry->ShimFlags);
        memset(tm, 0, sizeof(tm));
        ft_to_tm(entry->LastWriteTime, tm, len(tm));
        log("%sTime stamp : %s", X3, tm);

        if (dlen > sizeof(PCA_STORE_ENTRY)) {
            hexdump(&data[PCA_DATA_OFFSET], dlen - sizeof(PCA_STORE_ENTRY), PCA_DATA_OFFSET, X6);
        }
        log("\033[36m%s\033[0m", SEPARATOR);
    }
    log(
        "Note: it appeares that Windows 11 (staring with 22H2), this has\n"
        "become useless, and the necessary data is now saved to a file at\n"
        "%ws\\appcompat\\pca\\PcaAppLaunchDic.txt", (wchar_t (*)[260])0x7FFE0030
    );

cleanup:
    if (data) free(data);
    if (name) free(name);
    if (hndl) _Ok_(RegCloseKey(hndl));

    return ecode;
}