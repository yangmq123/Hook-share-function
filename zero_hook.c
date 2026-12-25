#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>
#include "MinHook.h"

/*
 * zero_hook.dll
 * -------------
 * Injected into ESurfingSvr.exe. Finds the manually-mapped Helper image
 * (unpacked from Mods\Helper.zem), then uses MinHook to detour
 *   CServicesStatusScanner::IsValidEnvironment  (Helper RVA 0x1C130)
 * so the function always returns 0. MinHook owns the inline patch/trampoline.
 *
 * Build: see README.md in this folder.
 */

typedef unsigned int (__fastcall *t_IsValidEnvironment)(void *self, void *arg);

static HMODULE g_self = NULL;
static t_IsValidEnvironment g_original = NULL;
static LPVOID g_target = NULL;
static wchar_t g_log_path[MAX_PATH] = {0};
static wchar_t g_stop_path[MAX_PATH] = {0};
static CRITICAL_SECTION g_log_cs;
static volatile LONG g_hits = 0;
static volatile LONG g_uninstalled = 0;

static const wchar_t ANCHOR[] =
    L"[CServicesStatusScanner::IsValidEnvironment] Entering...";
static const unsigned char EXPECTED_PROLOGUE[16] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c,
    0x24, 0x18, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48
};

static void log_line(const char *fmt, ...)
{
    char buf[1024];
    wchar_t wbuf[2048];
    va_list ap;
    int n;
    HANDLE h;
    DWORD written;
    int wn;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(buf) - 2) n = (int)sizeof(buf) - 3;
    buf[n++] = '\r';
    buf[n++] = '\n';
    buf[n] = 0;

    wn = MultiByteToWideChar(CP_UTF8, 0, buf, n, wbuf, (int)(sizeof(wbuf) / sizeof(wbuf[0]) - 1));
    if (wn <= 0) return;
    wbuf[wn] = 0;

    EnterCriticalSection(&g_log_cs);
    h = CreateFileW(g_log_path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        SetFilePointer(h, 0, NULL, FILE_END);
        WriteFile(h, wbuf, (DWORD)(wn * sizeof(wchar_t)), &written, NULL);
        CloseHandle(h);
    }
    LeaveCriticalSection(&g_log_cs);
}

static int is_readable_protect(DWORD protect)
{
    /* Check these bits before masking with 0xff. Stripping PAGE_GUARD and
       touching such a page raises STATUS_GUARD_PAGE_VIOLATION (0x80000001)
       and would take down the service. */
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return 0;
    protect &= 0xff;
    return protect == PAGE_READONLY || protect == PAGE_READWRITE ||
           protect == PAGE_WRITECOPY || protect == PAGE_EXECUTE_READ ||
           protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
}

static int range_readable(const void *addr, size_t len)
{
    const unsigned char *p = (const unsigned char *)addr;
    while (len) {
        MEMORY_BASIC_INFORMATION mbi;
        size_t chunk;
        if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
        if (mbi.State != MEM_COMMIT || !is_readable_protect(mbi.Protect)) return 0;
        chunk = (size_t)((const unsigned char *)mbi.BaseAddress + mbi.RegionSize - p);
        if (chunk > len) chunk = len;
        if (!chunk) return 0;
        p += chunk;
        len -= chunk;
    }
    return 1;
}

static void *find_helper_base(void)
{
    SYSTEM_INFO si;
    const unsigned char *p;
    const unsigned char *end;
    const size_t pat_len = wcslen(ANCHOR) * sizeof(wchar_t);

    GetSystemInfo(&si);
    p = (const unsigned char *)si.lpMinimumApplicationAddress;
    end = (const unsigned char *)si.lpMaximumApplicationAddress;

    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(p, &mbi, sizeof(mbi))) {
            p += 0x1000;
            continue;
        }
        if (mbi.State == MEM_COMMIT && is_readable_protect(mbi.Protect) && mbi.RegionSize >= pat_len) {
            const unsigned char *start = (const unsigned char *)mbi.BaseAddress;
            const unsigned char *stop = start + mbi.RegionSize - pat_len;
            const unsigned char *q = start;
            while (q <= stop) {
                const unsigned char *hit = (const unsigned char *)memchr(q, '[', (size_t)(stop - q + 1));
                if (!hit) break;
                if (hit[1] == 0 &&
                    memcmp(hit, ANCHOR, pat_len) == 0) {
                    const unsigned char *cand = hit - 0x29710; /* anchor RVA in this Helper build */
                    if (range_readable(cand, 2) && cand[0] == 'M' && cand[1] == 'Z' &&
                        range_readable(cand + 0x1C130, sizeof(EXPECTED_PROLOGUE)) &&
                        memcmp(cand + 0x1C130, EXPECTED_PROLOGUE, sizeof(EXPECTED_PROLOGUE)) == 0) {
                        return (void *)cand;
                    }
                }
                q = hit + 1;
            }
        }
        if ((size_t)(end - p) < mbi.RegionSize) break;
        p = (const unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    return NULL;
}

static unsigned int __fastcall Detour_ForceZero(void *self, void *arg)
{
    (void)self;
    (void)arg;
    /* Forced return: no call to the original detection routine. */
    LONG hit = InterlockedIncrement(&g_hits);
    if (hit <= 8 || (hit % 20) == 0) {
        log_line("CALL hit=%ld tid=%lu target=%p forced_ret=0x00000000",
                 hit, (unsigned long)GetCurrentThreadId(), g_target);
    }
    return 0;
}

static DWORD WINAPI hook_worker(LPVOID unused)
{
    char line[512];
    void *base = NULL;
    MH_STATUS st;
    (void)unused;

    for (int i = 0; i < 100 && base == NULL; i++) {
        base = find_helper_base();
        if (base == NULL) Sleep(100);
    }
    if (base == NULL) {
        log_line("HELPER_NOT_FOUND: Helper anchor/target prologue not found");
        return 1;
    }

    g_target = (unsigned char *)base + 0x1C130;
    snprintf(line, sizeof(line),
             "HELPER_FOUND base=%p target=%p rva=0x1C130", base, g_target);
    log_line("%s", line);

    st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
        log_line("INSTALL_FAIL MH_Initialize=%d", (int)st);
        return 2;
    }
    st = MH_CreateHook(g_target, (LPVOID)&Detour_ForceZero, (LPVOID *)&g_original);
    if (st != MH_OK) {
        log_line("INSTALL_FAIL MH_CreateHook=%d target=%p", (int)st, g_target);
        MH_Uninitialize();
        return 3;
    }
    st = MH_EnableHook(g_target);
    if (st != MH_OK) {
        log_line("INSTALL_FAIL MH_EnableHook=%d target=%p", (int)st, g_target);
        MH_RemoveHook(g_target);
        MH_Uninitialize();
        return 4;
    }
    log_line("INSTALL_OK target=%p trampoline=%p detour=%p status=%d force_return=0",
             g_target, (void *)g_original, (void *)&Detour_ForceZero, (int)st);

    /* A stop flag lets the user restore the original code without rebooting.
       Removing the flag is not needed; simply do not create it to stay hooked. */
    for (;;) {
        DWORD attr = GetFileAttributesW(g_stop_path);
        if (attr != INVALID_FILE_ATTRIBUTES) {
            MH_STATUS a = MH_DisableHook(g_target);
            MH_STATUS b = MH_RemoveHook(g_target);
            MH_STATUS c = MH_Uninitialize();
            InterlockedExchange(&g_uninstalled, 1);
            log_line("STOPPED disable=%d remove=%d uninit=%d hits=%ld",
                     (int)a, (int)b, (int)c, g_hits);
            break;
        }
        Sleep(500);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)
{
    (void)lpReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        WCHAR module_path[MAX_PATH];
        WCHAR *slash;
        g_self = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
        GetModuleFileNameW(hinstDLL, module_path, MAX_PATH);
        slash = wcsrchr(module_path, L'\\');
        if (slash) *slash = 0;
        swprintf(g_log_path, MAX_PATH, L"%ls\\zero_hook_events.log", module_path);
        swprintf(g_stop_path, MAX_PATH, L"%ls\\zero_hook_stop.flag", module_path);
        InitializeCriticalSection(&g_log_cs);
        {
            HANDLE th = CreateThread(NULL, 0, hook_worker, NULL, 0, NULL);
            if (th) CloseHandle(th);
        }
    }
    return TRUE;
}
