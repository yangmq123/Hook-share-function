#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <wchar.h>
#include <string.h>

/*
 * inject_zero.exe -- standalone x64 injector for zero_hook.dll
 *
 * - Finds the running ESurfingSvr.exe process (the LocalSystem service).
 * - Injects zero_hook.dll using VirtualAllocEx + WriteProcessMemory +
 *   CreateRemoteThread(LoadLibraryW).
 * - zero_hook.dll performs the MinHook detour and makes
 *   CServicesStatusScanner::IsValidEnvironment always return 0.
 *
 * Run inject_zero.exe --stop to create zero_hook_stop.flag beside the DLL;
 * the DLL worker then removes the MinHook hook and restores the original.
 */

static WCHAR g_dir[MAX_PATH];
static WCHAR g_dll[MAX_PATH];
static WCHAR g_events[MAX_PATH];
static WCHAR g_stop_flag[MAX_PATH];
static WCHAR g_result[MAX_PATH];
static FILE *g_report = NULL;

static void report(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);
    if (g_report) {
        va_start(ap, fmt);
        vfprintf(g_report, fmt, ap);
        va_end(ap);
        fputc('\n', g_report);
        fflush(g_report);
    }
}

static int is_elevated(void)
{
    HANDLE tok = NULL;
    TOKEN_ELEVATION te = {0};
    DWORD got = 0;
    int elevated = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &got))
            elevated = te.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    return elevated;
}

static int relaunch_elevated(void)
{
    WCHAR exe[MAX_PATH];
    WCHAR *args = NULL;
    const WCHAR *p;
    SHELLEXECUTEINFOW sei;
    DWORD exit_code = 0;
    HANDLE proc = NULL;

    GetModuleFileNameW(NULL, exe, MAX_PATH);
    p = GetCommandLineW();
    if (*p == L'"') { p++; while (*p && *p != L'"') p++; if (*p == L'"') p++; }
    else { while (*p && *p != L' ' && *p != L'\t') p++; }
    while (*p == L' ' || *p == L'\t') p++;
    if (*p) args = (WCHAR *)p;

    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = args;
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        printf("Elevation failed (ShellExecuteExW GetLastError=%lu). Run as administrator.\n", GetLastError());
        return 0;
    }
    proc = sei.hProcess;
    if (proc) {
        WaitForSingleObject(proc, 30000);
        GetExitCodeProcess(proc, &exit_code);
        CloseHandle(proc);
        return (int)exit_code;
    }
    return 0;
}

static void init_paths(void)
{
    WCHAR exe[MAX_PATH];
    WCHAR *slash;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    slash = wcsrchr(exe, L'\\');
    if (slash) *slash = 0;
    else wcscpy(exe, L".");
    wcsncpy(g_dir, exe, MAX_PATH - 1);
    g_dir[MAX_PATH - 1] = 0;
    swprintf(g_dll, MAX_PATH, L"%ls\\zero_hook.dll", g_dir);
    swprintf(g_events, MAX_PATH, L"%ls\\zero_hook_events.log", g_dir);
    swprintf(g_stop_flag, MAX_PATH, L"%ls\\zero_hook_stop.flag", g_dir);
    swprintf(g_result, MAX_PATH, L"%ls\\injector_result.log", g_dir);
}

static int file_exists_w(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static int enable_debug_privilege(void)
{
    HANDLE tok;
    LUID luid;
    TOKEN_PRIVILEGES tp;
    DWORD rc = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return 0;
    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) { CloseHandle(tok); return 0; }
    ZeroMemory(&tp, sizeof(tp));
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL)) rc = 0;
    else rc = (GetLastError() == ERROR_SUCCESS);
    CloseHandle(tok);
    return rc;
}

static DWORD find_svr_pid(void)
{
    HANDLE snap;
    PROCESSENTRY32W pe;
    DWORD pid = 0;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"ESurfingSvr.exe") == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static int wide_file_contains(const WCHAR *path, const WCHAR *needle)
{
    DWORD size = 0, got = 0;
    HANDLE h;
    char *buf;
    size_t nbytes, i;
    int found = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    size = GetFileSize(h, NULL);
    if (size == INVALID_FILE_SIZE || size == 0 || size > 16 * 1024 * 1024) { CloseHandle(h); return 0; }
    buf = (char *)HeapAlloc(GetProcessHeap(), 0, size);
    if (!buf) { CloseHandle(h); return 0; }
    if (ReadFile(h, buf, size, &got, NULL)) {
        nbytes = wcslen(needle) * sizeof(WCHAR);
        if (nbytes <= got) {
            for (i = 0; i + nbytes <= got; i += sizeof(WCHAR)) {
                if (memcmp(buf + i, needle, nbytes) == 0) { found = 1; break; }
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    CloseHandle(h);
    return found;
}

static int stop_existing_hook(void)
{
    HANDLE h = CreateFileW(g_stop_flag, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        report("[stop] cannot create stop flag: error=%lu", GetLastError());
        return 1;
    }
    CloseHandle(h);
    report("[stop] zero_hook_stop.flag created; zero_hook.dll will unhook within 500 ms");
    Sleep(1500);
    return 0;
}

int main(void)
{
    DWORD pid = 0;
    HANDLE proc = NULL, th = NULL;
    void *remote_path = NULL;
    HMODULE k32;
    FARPROC load_library;
    SIZE_T path_bytes;
    SIZE_T written = 0;
    DWORD exit_code = 0, wait_rc;
    int i;
    const WCHAR *cmd = GetCommandLineW();

    init_paths();
    if (!is_elevated()) {
        report("[elevate] not elevated; relaunching with UAC...");
        return relaunch_elevated();
    }
    g_report = _wfopen(g_result, L"wb");
    report("[info] elevated=1, dir=%ls", g_dir);

    if (wcsstr(cmd, L"--stop") != NULL) {
        int rc = stop_existing_hook();
        if (g_report) fclose(g_report);
        return rc;
    }

    if (!file_exists_w(g_dll)) {
        report("[error] DLL not found: %ls", g_dll);
        if (g_report) fclose(g_report);
        return 2;
    }
    DeleteFileW(g_stop_flag);   /* remove any old restore signal */
    DeleteFileW(g_events);      /* fresh proof log for this injection */
    report("[info] dll=%ls", g_dll);
    enable_debug_privilege();  /* best effort; elevated admin normally gets this */

    pid = find_svr_pid();
    if (pid == 0) {
        report("[error] ESurfingSvr.exe process not found");
        if (g_report) fclose(g_report);
        return 3;
    }
    report("[info] ESurfingSvr.exe PID=%lu", (unsigned long)pid);

    proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!proc) {
        report("[error] OpenProcess failed: %lu", GetLastError());
        if (g_report) fclose(g_report);
        return 4;
    }

    path_bytes = (wcslen(g_dll) + 1) * sizeof(WCHAR);
    remote_path = VirtualAllocEx(proc, NULL, path_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!remote_path) {
        report("[error] VirtualAllocEx failed: %lu", GetLastError());
        CloseHandle(proc);
        if (g_report) fclose(g_report);
        return 5;
    }
    if (!WriteProcessMemory(proc, remote_path, g_dll, path_bytes, (SIZE_T *)&written) || written != path_bytes) {
        report("[error] WriteProcessMemory failed: %lu (written=%lu)", GetLastError(), (unsigned long)written);
        VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
        CloseHandle(proc);
        if (g_report) fclose(g_report);
        return 6;
    }

    k32 = GetModuleHandleW(L"kernel32.dll");
    load_library = GetProcAddress(k32, "LoadLibraryW");
    if (!load_library) {
        report("[error] LoadLibraryW address not found");
        VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
        CloseHandle(proc);
        if (g_report) fclose(g_report);
        return 7;
    }

    th = CreateRemoteThread(proc, NULL, 0, (LPTHREAD_START_ROUTINE)load_library, remote_path, 0, NULL);
    if (!th) {
        report("[error] CreateRemoteThread failed: %lu", GetLastError());
        VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
        CloseHandle(proc);
        if (g_report) fclose(g_report);
        return 8;
    }
    wait_rc = WaitForSingleObject(th, 15000);
    if (wait_rc == WAIT_TIMEOUT) {
        report("[error] remote LoadLibraryW thread timed out");
        CloseHandle(th);
        VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
        CloseHandle(proc);
        if (g_report) fclose(g_report);
        return 9;
    }
    GetExitCodeThread(th, &exit_code);
    report("[info] remote LoadLibraryW exit_code=0x%08lX", (unsigned long)exit_code);
    CloseHandle(th);
    VirtualFreeEx(proc, remote_path, 0, MEM_RELEASE);
    CloseHandle(proc);

    /* The injected DLL starts its own worker thread in DllMain. Wait until
       zero_hook_events.log shows that MinHook was installed. */
    for (i = 0; i < 120; i++) {
        if (wide_file_contains(g_events, L"INSTALL_OK")) {
            report("[ok] zero_hook.dll installed: MinHook detour active, forced return = 0");
            report("[proof] %ls", g_events);
            if (g_report) fclose(g_report);
            return 0;
        }
        if (wide_file_contains(g_events, L"INSTALL_FAIL") ||
            wide_file_contains(g_events, L"HELPER_NOT_FOUND")) {
            report("[error] zero_hook.dll reported an install failure; see %ls", g_events);
            if (g_report) fclose(g_report);
            return 10;
        }
        Sleep(100);
    }
    report("[error] timed out waiting for INSTALL_OK; see %ls", g_events);
    if (g_report) fclose(g_report);
    return 11;
}
