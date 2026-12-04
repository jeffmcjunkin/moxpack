/* Fixed NT5 AMD64 bootstrap. No CRT, external commands, policy changes or reboot. */
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef int BOOL;
typedef int LONG;
typedef unsigned long long ULONG_PTR;
typedef void *HANDLE;
typedef struct { DWORD data1; WORD data2, data3; BYTE data4[8]; } GUID;
typedef struct { DWORD size, major, minor, build, platform; WCHAR csd[128];
                 WORD sp_major, sp_minor, suite; BYTE product_type, reserved; } OS_INFO;
typedef struct { DWORD size; WCHAR catalog[260], signer[260], version[260]; } INF_SIGNER;
typedef struct { DWORD encoding; const BYTE *encoded; DWORD bytes; void *info; HANDLE store; } CERT_CONTEXT;
typedef struct { DWORD bytes; const BYTE *data; } HASH_BLOB;
typedef struct { const BYTE *data; DWORD bytes; const BYTE *sha1; const WCHAR *store; } PINNED_CERT;
typedef struct { DWORD size, version; const WCHAR *catalog, *tag, *member; HANDLE file;
                 BYTE *hash; DWORD hash_bytes; void *context; } TRUST_CATALOG;
typedef struct { DWORD size; void *policy, *sip; DWORD ui, revocation, choice;
                 TRUST_CATALOG *catalog; DWORD state_action; HANDLE state; WCHAR *url;
                 DWORD flags, ui_context; } TRUST_DATA;
#define API __declspec(dllimport)
API void ExitProcess(DWORD);
API DWORD GetLastError(void);
API HANDLE GetStdHandle(DWORD);
API BOOL WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
API WCHAR *GetCommandLineW(void);
API BOOL GetVersionExW(OS_INFO *);
API HANDLE CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
API BOOL CloseHandle(HANDLE);
API const CERT_CONTEXT *CertCreateCertificateContext(DWORD, const BYTE *, DWORD);
API BOOL CertFreeCertificateContext(const CERT_CONTEXT *);
API BOOL CertGetCertificateContextProperty(const CERT_CONTEXT *, DWORD, void *, DWORD *);
API HANDLE CertOpenStore(const char *, DWORD, ULONG_PTR, DWORD, const void *);
API BOOL CertCloseStore(HANDLE, DWORD);
API BOOL CertAddCertificateContextToStore(HANDLE, const CERT_CONTEXT *, DWORD, const CERT_CONTEXT **);
API const CERT_CONTEXT *CertFindCertificateInStore(HANDLE, DWORD, DWORD, DWORD, const void *, const CERT_CONTEXT *);
API BOOL SetupVerifyInfFileW(const WCHAR *, void *, INF_SIGNER *);
API BOOL UpdateDriverForPlugAndPlayDevicesW(HANDLE, const WCHAR *, const WCHAR *, DWORD, BOOL *);
API BOOL CryptCATAdminCalcHashFromFileHandle(HANDLE, DWORD *, BYTE *, DWORD);
API LONG WinVerifyTrust(HANDLE, const GUID *, TRUST_DATA *);
#define INVALID_HANDLE ((HANDLE)(ULONG_PTR)-1)
#define ASSERT_SIZE(name, type, size) typedef char name[(sizeof(type) == size) ? 1 : -1]
ASSERT_SIZE(dword_is_32, DWORD, 4);
ASSERT_SIZE(pointer_is_64, HANDLE, 8);
ASSERT_SIZE(wchar_is_16, WCHAR, 2);
ASSERT_SIZE(os_abi, OS_INFO, 284);
ASSERT_SIZE(inf_abi, INF_SIGNER, 1564);
ASSERT_SIZE(context_abi, CERT_CONTEXT, 40);
ASSERT_SIZE(hash_abi, HASH_BLOB, 16);
ASSERT_SIZE(catalog_abi, TRUST_CATALOG, 64);
ASSERT_SIZE(trust_abi, TRUST_DATA, 80);
#include "DriverCertificates.h"
static const WCHAR inf_path[] = L"C:\\Moxpack\\drivers\\vioserial\\vioser.inf";
static const WCHAR catalog_path[] = L"C:\\Moxpack\\drivers\\vioserial\\vioser.cat";
static const WCHAR installed_sys_path[] = L"C:\\WINDOWS\\System32\\drivers\\vioser.sys";
static const WCHAR hardware_id[] = L"PCI\\VEN_1AF4&DEV_1003&SUBSYS_00031AF4&REV_00";
static const WCHAR *const members[3] = {inf_path,
    L"C:\\Moxpack\\drivers\\vioserial\\vioser.sys",
    L"C:\\Moxpack\\drivers\\vioserial\\WdfCoInstaller01009.dll"};
static const GUID generic_verify = {0x00aac56b,0xcd44,0x11d0,{0x8c,0xc2,0,0xc0,0x4f,0xc2,0x95,0xee}};
static char output[4096];
static DWORD used, signature_result;
static BOOL authenticode_trusted, reboot_required;
static BOOL read_only, source_catalog_trusted, installed_sys_trusted;
static const char *stage = "arguments", *action = "driver-install";
static void zero(void *p, DWORD n) { volatile BYTE *b = (volatile BYTE *)p; while (n--) *b++ = 0; }
static BOOL same_bytes(const BYTE *a, const BYTE *b, DWORD n) {
    DWORD i; for (i = 0; i < n; i++) if (a[i] != b[i]) return 0; return 1;
}
static BOOL same_wide(const WCHAR *a, const WCHAR *b, BOOL fold) {
    DWORD i;
    for (i = 0; i < 260; i++) {
        WCHAR x = a[i], y = b[i];
        if (fold) {
            if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
            if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        }
        if (x != y) return 0;
        if (!x) return 1;
    }
    return 0;
}
static void append(const char *s) {
    while (*s) { if (used >= sizeof(output) - 2) ExitProcess(1); output[used++] = *s++; }
}
static void number(DWORD value) {
    char digits[10]; DWORD n = 0;
    do { digits[n++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (n) { char text[2]; text[0] = digits[--n]; text[1] = 0; append(text); }
}
static void finish(BOOL passed, DWORD error) {
    DWORD written = 0;
    append("{\"schema_version\":1,\"action\":\""); append(action);
    append("\",\"passed\":"); append(passed ? "true" : "false");
    append(",\"stage\":\""); append(stage); append("\",\"win32_error\":"); number(error);
    append(",\"install_flags\":"); number(read_only ? 0 : 4);
    append(",\"hardware_id\":\"PCI\\\\VEN_1AF4&DEV_1003&SUBSYS_00031AF4&REV_00\"");
    append(",\"inf_path\":\"C:\\\\Moxpack\\\\drivers\\\\vioserial\\\\vioser.inf\"");
    append(",\"signature_result\":"); number(signature_result);
    append(",\"authenticode_trusted\":"); append(authenticode_trusted ? "true" : "false");
    append(",\"reboot_required\":"); append(reboot_required ? "true" : "false");
    if (read_only) {
        append(",\"read_only\":true,\"store_writes\":false");
        append(",\"source_catalog_trusted\":"); append(source_catalog_trusted ? "true" : "false");
        append(",\"installed_sys_path\":\"C:\\\\WINDOWS\\\\System32\\\\drivers\\\\vioser.sys\"");
        append(",\"installed_sys_trusted\":"); append(installed_sys_trusted ? "true" : "false");
    }
    append(",\"certificates\":"); append(certificate_json); append("}\r\n");
    if (!WriteFile(GetStdHandle((DWORD)-11), output, used, &written, (void *)0) || written != used) ExitProcess(1);
    ExitProcess(passed ? 0 : 1);
}
static DWORD last_error(void) { DWORD error = GetLastError(); return error ? error : 13; }
static DWORD check_context(const CERT_CONTEXT *context, const PINNED_CERT *pin) {
    BYTE hash[20]; DWORD bytes = sizeof(hash);
    if (!context || context->bytes != pin->bytes || !same_bytes(context->encoded, pin->data, pin->bytes)) return 13;
    if (!CertGetCertificateContextProperty(context, 3, hash, &bytes)) return last_error();
    if (bytes != 20 || !same_bytes(hash, pin->sha1, 20)) return 13;
    return 0;
}
static DWORD check_certificates(void) {
    DWORD i, error;
    for (i = 0; i < 3; i++) {
        const CERT_CONTEXT *context = CertCreateCertificateContext(1, certificates[i].data, certificates[i].bytes);
        if (!context) return last_error();
        error = check_context(context, &certificates[i]);
        if (!CertFreeCertificateContext(context) && !error) error = last_error();
        if (error) return error;
    }
    return 0;
}
static DWORD verify_certificate(const PINNED_CERT *pin) {
    DWORD error = 0; HANDLE store; const CERT_CONTEXT *stored; HASH_BLOB hash;
    /* OPEN_EXISTING + READONLY: verification cannot create or change a store. */
    store = CertOpenStore((const char *)(ULONG_PTR)10, 0, 0, 0x20000 | 0x4000 | 0x8000, pin->store);
    if (!store) return last_error();
    hash.bytes = 20; hash.data = pin->sha1;
    stored = CertFindCertificateInStore(store, 1, 0, 0x10000, &hash, (const CERT_CONTEXT *)0);
    if (!stored) error = last_error();
    else {
        error = check_context(stored, pin);
        if (!CertFreeCertificateContext(stored) && !error) error = last_error();
    }
    if (!CertCloseStore(store, 0) && !error) error = last_error();
    return error;
}
static DWORD install_certificate(const PINNED_CERT *pin) {
    DWORD error = 0; HANDLE store; const CERT_CONTEXT *context;
    context = CertCreateCertificateContext(1, pin->data, pin->bytes);
    if (!context) return last_error();
    store = CertOpenStore((const char *)(ULONG_PTR)10, 0, 0, 0x20000, pin->store);
    if (!store) { error = last_error(); CertFreeCertificateContext(context); return error; }
    if (!CertAddCertificateContextToStore(store, context, 2, (const CERT_CONTEXT **)0)) error = last_error();
    if (!CertFreeCertificateContext(context) && !error) error = last_error();
    if (!CertCloseStore(store, 0) && !error) error = last_error();
    if (error) return error;
    return verify_certificate(pin);
}
static DWORD verify_member(const WCHAR *path) {
    HANDLE file; BYTE hash[20]; DWORD bytes = sizeof(hash), i, error = 0;
    WCHAR tag[41]; TRUST_CATALOG catalog; TRUST_DATA trust; LONG status;
    static const WCHAR hex[] = L"0123456789ABCDEF";
    file = CreateFileW(path, 0x80000000, 1, (void *)0, 3, 0, (HANDLE)0);
    if (file == INVALID_HANDLE) return last_error();
    if (!CryptCATAdminCalcHashFromFileHandle(file, &bytes, hash, 0)) error = last_error();
    else if (bytes != 20) error = 13;
    if (error) { CloseHandle(file); return error; }
    for (i = 0; i < 20; i++) { tag[i * 2] = hex[hash[i] >> 4]; tag[i * 2 + 1] = hex[hash[i] & 15]; }
    tag[40] = 0;
    zero(&catalog, sizeof(catalog)); zero(&trust, sizeof(trust));
    catalog.size = sizeof(catalog); catalog.catalog = catalog_path; catalog.tag = tag;
    catalog.member = path; catalog.file = file; catalog.hash = hash; catalog.hash_bytes = bytes;
    trust.size = sizeof(trust); trust.ui = 2; trust.choice = 2; trust.catalog = &catalog; trust.state_action = 1;
    /* Default Authenticode policy, including countersignature time. No ignore flags. */
    status = WinVerifyTrust(INVALID_HANDLE, &generic_verify, &trust);
    signature_result = (DWORD)status;
    trust.state_action = 2;
    {
        LONG closed = WinVerifyTrust(INVALID_HANDLE, &generic_verify, &trust);
        if (status == 0 && closed != 0) status = closed;
    }
    if (status != 0) error = (DWORD)status;
    if (!CloseHandle(file) && !error) error = last_error();
    return error;
}
static DWORD verify_inf(void) {
    INF_SIGNER info; BOOL result;
    zero(&info, sizeof(info)); info.size = sizeof(info);
    result = SetupVerifyInfFileW(inf_path, (void *)0, &info);
    signature_result = result ? 0 : GetLastError();
    if (!result && signature_result != 0xe0000241) return signature_result ? signature_result : 13;
    if (!same_wide(info.catalog, catalog_path, 1) || !same_wide(info.signer, L"Red Hat, Inc.", 0)) return 13;
    authenticode_trusted = 1;
    return 0;
}
/* Fixed verbs only; no configurable paths, certificate stores or policy flags. */
static DWORD command_mode(const WCHAR *line) {
    DWORD n = 0;
    if (*line == '"') {
        line++;
        while (*line && *line != '"' && n++ < 32768) line++;
        if (*line != '"') return 0;
        line++;
    } else {
        while (*line && *line != ' ' && *line != '\t' && n++ < 32768) line++;
    }
    if (n >= 32768) return 0;
    while (*line == ' ' || *line == '\t') line++;
    if (!*line) return 1;
    if (same_wide(line, L"--self-test", 0)) return 2;
    if (same_wide(line, L"--verify", 0)) return 3;
    return 0;
}
static void self_test(void) {
    DWORD error; HANDLE file; INF_SIGNER info;
    const WCHAR *missing = L"C:\\Moxpack\\__driverinstall_selftest_missing__.inf";
    action = "driver-self-test"; stage = "certificate-parse";
    error = check_certificates(); if (error) finish(0, error);
    stage = "missing-inf-api";
    file = CreateFileW(missing, 0x80000000, 1, (void *)0, 3, 0, (HANDLE)0);
    if (file != INVALID_HANDLE) { CloseHandle(file); finish(0, 183); }
    error = GetLastError(); if (error != 2 && error != 3) finish(0, error);
    zero(&info, sizeof(info)); info.size = sizeof(info);
    if (SetupVerifyInfFileW(missing, (void *)0, &info)) finish(0, 13);
    signature_result = GetLastError();
    if (signature_result != 2 && signature_result != 3) finish(0, signature_result);
    stage = "self-test-complete"; finish(1, 0);
}
void driver_entry(void) {
    OS_INFO os; DWORD error, i, mode = command_mode(GetCommandLineW());
    if (!mode) finish(0, 87);
    if (mode == 2) self_test();
    if (mode == 3) { action = "driver-verify"; read_only = 1; }
    stage = "os-guard"; zero(&os, sizeof(os)); os.size = sizeof(os);
    if (!GetVersionExW(&os)) finish(0, last_error());
    if (os.platform != 2 || os.major != 5 || os.minor != 2 || os.sp_major != 2 ||
            (os.product_type != 2 && os.product_type != 3)) finish(0, 1150);
    stage = "certificate-parse"; error = check_certificates(); if (error) finish(0, error);
    stage = "certificate-store";
    for (i = 0; i < 3; i++) {
        error = read_only ? verify_certificate(&certificates[i]) : install_certificate(&certificates[i]);
        if (error) finish(0, error);
    }
    stage = "catalog-signature";
    for (i = 0; i < 3; i++) { error = verify_member(members[i]); if (error) finish(0, error); }
    source_catalog_trusted = 1;
    if (read_only) {
        stage = "installed-sys-signature";
        error = verify_member(installed_sys_path); if (error) finish(0, error);
        installed_sys_trusted = 1;
    }
    stage = "inf-signature"; error = verify_inf(); if (error) finish(0, error);
    if (read_only) { stage = "complete"; finish(1, 0); }
    stage = "device-install";
    if (!UpdateDriverForPlugAndPlayDevicesW((HANDLE)0, hardware_id, inf_path, 4, &reboot_required))
        finish(0, last_error());
    stage = "complete"; finish(1, 0);
}
