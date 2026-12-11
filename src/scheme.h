#ifndef SCHEME_H
#define SCHEME_H

#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif

#ifndef UNICODE
    #define UNICODE
#endif

#ifndef _UNICODE
    #define _UNICODE
#endif

#include <stdio.h>
#include <stdint.h>
#include <windows.h>

#pragma comment (lib, "advapi32")

static const wchar_t * const AppCompatCache =
    L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache";

static const wchar_t * const AppCompatFlags =
    L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store";

#define SEPARATOR "------------------------------------------------------------"
#define X   " "
#define X3  "   "
#define X6  "      "
#define EOL "\r\n"
#define len(x) (sizeof(x) / sizeof((x)[0]))
#define PRINTLN(stream, eol, fmt, ...) do { \
    fprintf(stream, fmt, ##__VA_ARGS__);    \
    fprintf(stream, eol ? EOL : "");        \
} while(0)
#define add(fmt, ...) PRINTLN(stdout, 0, fmt, ##__VA_ARGS__)
#define err(fmt, ...) PRINTLN(stderr, 1, "\033[1;91m" fmt "\033[0m", ##__VA_ARGS__)
#define log(fmt, ...) PRINTLN(stdout, 1, fmt, ##__VA_ARGS__)

#pragma pack(push, 1)
typedef struct _SHIM_ENTRY_HEAD {
    uint8_t  Magic[4];
    uint32_t PayloadCrc;
    uint32_t EntrySize;
    uint16_t PathLength;
    _Field_size_bytes_(PathLength / sizeof(wchar_t)) wchar_t Path[];
} SHIM_ENTRY_HEAD, *PSHIM_ENTRY_HEAD;

typedef struct _SHIM_ENTRY_TAIL {
    FILETIME LastWriteTime;
    uint32_t DataSize;
    _Field_size_bytes_(DataSize) uint8_t Data[];
} SHIM_ENTRY_TAIL, *PSHIM_ENTRY_TAIL;

typedef struct _PCA_STORE_ENTRY {
    uint8_t  Magic[4];
    uint32_t Version;
    uint32_t Flags;
    uint32_t AppTypeFlags;
    uint32_t HeaderSize;
    uint32_t FileSize;
    uint64_t ShimFlags;
    uint8_t  Reserved[12];
    FILETIME LastWriteTime;
    // other data
} PCA_STORE_ENTRY, *PPCA_STORE_ENTRY;
#pragma pack(pop)

// first three fields of head
#define PRECEDING_IN_BYTES 12
// PCA data offset
#define PCA_DATA_OFFSET 52

typedef struct _WSTR_VIEW {
    const wchar_t *ptr;
    int32_t        len;
} WSTR_VIEW;

typedef union _PKG_VERSION {
    uint64_t Raw;
    struct {
        uint16_t Revision;
        uint16_t Build;
        uint16_t Minor;
        uint16_t Major;
    } Parts;
} PKG_VERSION;

typedef struct _APPX_ENTRY {
    uint32_t    Flags;
    PKG_VERSION PkgVersion;
    PKG_VERSION OsVersion;
    uint16_t    Arch;
    WSTR_VIEW   Name;
    WSTR_VIEW   PublisherId;
    WSTR_VIEW   Extra;
} APPX_ENTRY, *PAPPX_ENTRY;

void enable_ansi_escape(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out == INVALID_HANDLE_VALUE) return;

    DWORD mode = 0;
    if (!GetConsoleMode(out, &mode)) return;

    mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(out, mode);
}

void get_last_error(DWORD ecode) {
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

    err("[!] Unknown error: %u", ecode);
}

#define CHECK(status, action) do { \
    DWORD _err_ = (status);        \
    if (_err_ != ERROR_SUCCESS) {  \
        get_last_error(_err_);     \
        if (action) {              \
            ecode = _err_;         \
            goto cleanup;          \
        }                          \
    }                              \
} while(0)
#define _Check_status_(status) CHECK(status, 1)
#define _Ok_(status) CHECK(status, 0)

char *ft_to_tm(FILETIME ft, char *buf, size_t buf_len) {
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

#endif