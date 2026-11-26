#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <locale.h>
#include "scheme.h"

static void        get_last_error(DWORD ecode);
static uint64_t    parse_hex_view(const wchar_t *ptr, int32_t count);
static bool        parse_appx_inline(const wchar_t *path, uint16_t path_bytes, PAPPX_ENTRY out);
static const char *arch_to_str(uint16_t arch);
static char       *ft_to_tm(FILETIME ft, char *buf, size_t buf_len);

static void enbale_ansi_escape(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out == INVALID_HANDLE_VALUE) return;

    DWORD mode = 0;
    if (!GetConsoleMode(out, &mode)) return;

    mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(out, mode);
}

int32_t wmain(void) {
    _wsetlocale(LC_CTYPE, L"");
    enbale_ansi_escape();

    HKEY hndl = NULL;
    uint8_t *buf = NULL;
    DWORD type = 0, size = 0;
    const wchar_t *key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache";

    LSTATUS status = RegOpenKeyEx(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE, &hndl);
    if (status != ERROR_SUCCESS) {
        get_last_error(status);
        return status;
    }

    status = RegQueryValueEx(hndl, L"AppCompatCache", NULL, &type, NULL, &size);
    if (status != ERROR_SUCCESS) goto cleanup;

    if (type != REG_BINARY || size < 4) {
        status = ERROR_DATATYPE_MISMATCH;
        goto cleanup;
    }

    buf = (uint8_t *)malloc(size);
    if (!buf) {
        status = ERROR_OUTOFMEMORY;
        goto cleanup;
    }

    status = RegQueryValueEx(hndl, L"AppCompatCache", NULL, NULL, buf, &size);
    if (status != ERROR_SUCCESS) goto cleanup;

    uint32_t ofs = *(uint32_t *)buf;
    log("[*] Header offset: 0x%X (%u bytes), Total buffer: %u bytes\n", ofs, ofs, size);

    char tm[24];
    uint32_t idx = 0;

    while (ofs + sizeof(SHIM_ENTRY_HEAD) <= size) {
        PSHIM_ENTRY_HEAD seh = (PSHIM_ENTRY_HEAD)&buf[ofs];
        if (memcmp(seh->Magic, "10ts", 4) != 0) break;

        uint32_t full_entry_size = PRECEDING_IN_BYTES + seh->EntrySize;
        if (ofs + full_entry_size > size || seh->EntrySize < sizeof(uint16_t) + sizeof(SHIM_ENTRY_TAIL)) {
            err("[!] Corrupted entry at 0x%X", ofs);
            break;
        }

        uint32_t tail_ofs = ofs + (uint32_t)sizeof(SHIM_ENTRY_HEAD) + seh->PathLength;
        if (tail_ofs + sizeof(SHIM_ENTRY_TAIL) > ofs + full_entry_size) break;
        PSHIM_ENTRY_TAIL set = (PSHIM_ENTRY_TAIL)&buf[tail_ofs];

        memset(tm, 0, sizeof(tm));
        ft_to_tm(set->LastWriteTime, tm, len(tm));

        APPX_ENTRY appx;
        if (parse_appx_inline(seh->Path, seh->PathLength, &appx)) {
            add("[%4u] \033[1;93m[AppX]\033[0m %s | \033[1;97mFlags: 0x%008X | Arch: %s (0x%04X) |"
                " Name: %.*ws | Pub: %.*ws | Ver: %u.%u.%u.%u | Sys: %u.%u.%u.%u\033[0m",
                idx, tm, appx.Flags, arch_to_str(appx.Arch), appx.Arch,
                appx.Name.len, appx.Name.ptr,
                appx.PublisherId.len, appx.PublisherId.ptr,
                appx.PkgVersion.Parts.Major, appx.PkgVersion.Parts.Minor,
                appx.PkgVersion.Parts.Build, appx.PkgVersion.Parts.Revision,
                appx.OsVersion.Parts.Major, appx.OsVersion.Parts.Minor,
                appx.OsVersion.Parts.Build, appx.OsVersion.Parts.Revision
            );
            if (appx.Extra.len > 0)
                add(" | Extra: %.*ws", appx.Extra.len, appx.Extra.ptr);
            add(EOL);
        } else {
            uint32_t char_count = (int32_t)(seh->PathLength / sizeof(wchar_t));
            log("[%4u] \033[1;96m[File]\033[1;97m %s | %.*ws\033[0m", idx, tm, char_count, seh->Path);
        }

        idx++;
        ofs += full_entry_size;
    }

    log("\n[*] Total parsed entries: %u", idx - 1);

cleanup:
    if (buf) free(buf);
    if (status != ERROR_SUCCESS) get_last_error(status);
    if (hndl) {
        status = RegCloseKey(hndl);
        if (status != ERROR_SUCCESS)
            get_last_error(status);
    }

    return status;
}

static void get_last_error(DWORD ecode) {
    LPWSTR msg = NULL;
    DWORD size = FormatMessage(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS |
        FORMAT_MESSAGE_ALLOCATE_BUFFER, NULL, ecode, GetUserDefaultLangID(),
        (LPWSTR)&msg, 0, NULL
    );

    if (size) {
        err("%.*ws", (int32_t)(size - sizeof(wchar_t)), msg);
        if (LocalFree(msg) != NULL)
            err("[!] LocalFree fatal error.");
        
        return;
    }

    err("[!] Unknown error has been occured.");
}

static uint64_t parse_hex_view(const wchar_t *ptr, int32_t count) {
    uint64_t val = 0;
    for (int32_t i = 0; i < count; i++) {
        wchar_t c = ptr[i];
        uint64_t digit = 0;
        if (c >= L'0' && c <= L'9')
            digit = (uint64_t)(c - L'0');
        else if (c >= L'a' && c <= L'f')
            digit = (uint64_t)(c - L'a' + 10);
        else if (c >= L'A' && c <= L'F')
            digit = (uint64_t)(c - L'A' + 10);
        else
            break;
        
        val = (val << 4) | digit;
    }
    return val;
}

static bool parse_appx_inline(const wchar_t *path, uint16_t path_bytes, PAPPX_ENTRY out) {
    memset(out, 0, sizeof(APPX_ENTRY));

    const wchar_t *cur = path;
    const wchar_t *end = (const wchar_t *)((const uint8_t *)path + path_bytes);

    bool has_tab = false;
    for (const wchar_t *p = cur; p < end; ++p) {
        if (*p == L'\t') {
            has_tab = true;
            break;
        }
    }
    if (!has_tab) return false;

    WSTR_VIEW raw_fields[7] = { 0 };
    int32_t field_idx = 0;

    while (cur < end && field_idx < 7) {
        const wchar_t *next_tab = cur;
        while (next_tab < end && *next_tab != L'\t') {
            next_tab++;
        }

        raw_fields[field_idx].ptr = cur;
        raw_fields[field_idx].len = (int32_t)(next_tab - cur);
        field_idx++;

        cur = (next_tab < end) ? (next_tab + 1) : end;
    }

    out->Flags = (uint32_t)parse_hex_view(raw_fields[0].ptr, raw_fields[0].len);
    out->PkgVersion.Raw = parse_hex_view(raw_fields[1].ptr, raw_fields[1].len);
    out->OsVersion.Raw = parse_hex_view(raw_fields[2].ptr, raw_fields[2].len);
    out->Arch = (uint16_t)(parse_hex_view(raw_fields[3].ptr, raw_fields[3].len));
    out->Name = raw_fields[4];
    out->PublisherId = raw_fields[5];
    out->Extra = raw_fields[6];

    return true;
}

static const char *arch_to_str(uint16_t arch) {
    switch (arch) {
        case 0x8664: return "x64";
        case 0x014c: return "x86";
        case 0xaa64: return "ARM64";
        default:     return "n/a";
    }
}

static char *ft_to_tm(FILETIME ft, char *buf, size_t buf_len) {
    SYSTEMTIME st;
    if (buf_len < 20) return buf;

    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) {
        sprintf_s(buf, buf_len, "0000-00-00 00:00:00");
        return buf;
    }

    if (!FileTimeToSystemTime(&ft, &st) ||
        !SystemTimeToTzSpecificLocalTime(NULL, &st, &st))
        sprintf_s(buf, buf_len, "Invalid FILETIME");
    else
        sprintf_s(buf, buf_len, "%04d-%02d-%02d %02d:%02d:%02d",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        );

    return buf;
}