/* NT5 x64 R2 identification. No CRT, SDK headers, registry writes or arguments.
 * https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getsystemmetrics
 * SM_SERVERR2 (89) returns the R2 build number; zero identifies a non-R2 OS.
 */
typedef unsigned long DWORD;
typedef void *HANDLE;
__declspec(dllimport) int __stdcall GetSystemMetrics(int index);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD number);
__declspec(dllimport) int __stdcall WriteFile(HANDLE file, const void *data,
                                             DWORD size, DWORD *written, void *overlapped);
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(DWORD code);

void probe_entry(void)
{
    static const char prefix[] = "{\"schema_version\":1,\"sm_serverr2\":";
    char output[80], digits[10];
    DWORD length = 0, count = 0, written = 0, value;
    int metric = GetSystemMetrics(89);
    HANDLE stream = GetStdHandle((DWORD)-11);
    if (metric < 0 || !stream || stream == (HANDLE)-1)
        ExitProcess(1);
    value = (DWORD)metric;
    while (length < sizeof(prefix) - 1) {
        output[length] = prefix[length];
        ++length;
    }
    do {
        digits[count++] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    while (count)
        output[length++] = digits[--count];
    output[length++] = '}';
    output[length++] = '\r';
    output[length++] = '\n';
    if (!WriteFile(stream, output, length, &written, (void *)0) || written != length)
        ExitProcess(1);
    ExitProcess(0);
}
