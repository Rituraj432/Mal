/*=============================================================================
  ZKShield.c  -  kernel-mode shield for Neural Watchdog v3.0

  Components
  ----------
  1. Minifilter (FltMgr)
       - IRP_MJ_CREATE pre-op : deny write/delete/rename on protected paths
       - IRP_MJ_DIRECTORY_CONTROL post-op : hide matching names from queries
  2. ObRegisterCallbacks
       - strip PROCESS_TERMINATE / VM_WRITE / VM_OPERATION / SUSPEND_RESUME /
         SET_INFORMATION / SET_QUOTA / CREATE_THREAD / DUP_HANDLE on protected
         processes (pid list + image-name list)
       - strip THREAD_TERMINATE / SUSPEND_RESUME / SET_CONTEXT / ... on threads
         belonging to protected processes
  3. PsSetCreateProcessNotifyRoutineEx
       - block creation of blacklisted tools (taskmgr, procexp, procmon, x64dbg...)
  4. CmRegisterCallbackEx
       - block delete / set-value on protected registry paths
  5. Control device \\.\ZKShield (METHOD_BUFFERED IOCTLs)

  IOCTL function codes (CTL_CODE(FILE_DEVICE_UNKNOWN, fn, METHOD_BUFFERED, ANY))
      0x800 version/status    0x801 protect pid      0x802 unprotect pid
      0x803 protect name      0x804 block name       0x805 protect path
      0x806 hide name         0x807 clear            0x808 kernel read
      0x809 kernel write      0x80A terminate pid    0x80B kill by image
      0x80C status            0x80D protect regkey  0x80E allow pid (exempt)
      0x80F disallow pid

  v4 fixes
      - directory-hide post-op: middle-entry NextEntryOffset was written wrong
        (it copied the removed entry's offset instead of the distance from prev)
      - added IRP_MJ_SET_INFORMATION pre-op (rename/delete/disable via handle)
      - added registry protect list + exempt-PID list (watchdog can still write
        its own log/model while the filter is active)
      - replaced _wcsicmp with a kernel-safe wide compare

  NOTE: this driver is unsigned. Load it with DSE off (KDU / testsigning).
        Build with build_driver.bat (WDK required).
=============================================================================*/

#include <fltKernel.h>
#include <ntddk.h>

/* make sure the prototype is visible on every WDK version */
NTSTATUS NTAPI ZwQuerySystemInformation(ULONG SystemInformationClass,
                                        PVOID SystemInformation,
                                        ULONG SystemInformationLength,
                                        PULONG ReturnLength);

#pragma warning(push)
#pragma warning(disable:4201)
#pragma warning(disable:4244)
#pragma warning(disable:4055)
#pragma warning(disable:4100)

#define ZK_VERSION           0x0400

#define ZK_DEVICE_NAME       L"\\Device\\ZKShield"
#define ZK_SYMLINK_NAME      L"\\DosDevices\\ZKShield"

#define ZK_MAX_ITEMS         48
#define ZK_NAME_LEN          64
#define ZK_PATH_LEN          260
#define ZK_MAX_RW            4096

#define ZK_FN_VERSION        0x800
#define ZK_FN_PROTECT_PID    0x801
#define ZK_FN_UNPROTECT_PID  0x802
#define ZK_FN_PROTECT_NAME   0x803
#define ZK_FN_BLOCK_NAME     0x804
#define ZK_FN_PROTECT_PATH   0x805
#define ZK_FN_HIDE_NAME      0x806
#define ZK_FN_CLEAR          0x807
#define ZK_FN_READ           0x808
#define ZK_FN_WRITE          0x809
#define ZK_FN_TERMINATE      0x80A
#define ZK_FN_KILL_NAME      0x80B
#define ZK_FN_STATUS         0x80C
#define ZK_FN_PROTECT_REG    0x80D   /* add a registry path substring to protect */
#define ZK_FN_ALLOW_PID      0x80E   /* exempt a PID from file/registry blocking */
#define ZK_FN_DISALLOW_PID   0x80F   /* remove an exemption */

#define ZK_CTL(fn) CTL_CODE(FILE_DEVICE_UNKNOWN, (fn), METHOD_BUFFERED, FILE_ANY_ACCESS)

/* component bitmask (ZK_STATUS.Components) */
#define ZKC_FILTER           0x01
#define ZKC_OB               0x02
#define ZKC_PSNOTIFY         0x04
#define ZKC_CM               0x08
#define ZKC_DEVICE           0x10

typedef struct _ZK_PID_REQUEST {
    ULONG Pid;
    ULONG Reserved;
} ZK_PID_REQUEST;

typedef struct _ZK_STRING_REQUEST {
    WCHAR Text[ZK_PATH_LEN];
} ZK_STRING_REQUEST;

typedef struct _ZK_RW_HEADER {
    ULONG64 Address;
    ULONG   Size;
    ULONG   Reserved;
} ZK_RW_HEADER;

typedef struct _ZK_STATUS {
    ULONG Version;
    ULONG ProtectedPids;
    ULONG ProtectedNames;
    ULONG BlockedNames;
    ULONG ProtectedPaths;
    ULONG HiddenNames;
    ULONG Components;
    ULONG Reserved;
} ZK_STATUS;

typedef struct _ZK_STATE {
    KSPIN_LOCK Lock;
    ULONG PidCount;
    ULONG Pids[ZK_MAX_ITEMS];
    ULONG PNameCount;
    CHAR  PNames[ZK_MAX_ITEMS][ZK_NAME_LEN];
    ULONG BNameCount;
    CHAR  BNames[ZK_MAX_ITEMS][ZK_NAME_LEN];
    ULONG HNameCount;
    WCHAR HNames[ZK_MAX_ITEMS][ZK_NAME_LEN];
    ULONG PathCount;
    WCHAR Paths[ZK_MAX_ITEMS][ZK_PATH_LEN];
    ULONG RegCount;
    WCHAR RegPaths[ZK_MAX_ITEMS][ZK_PATH_LEN];
    ULONG ExemptCount;
    ULONG ExemptPids[ZK_MAX_ITEMS];
    LARGE_INTEGER RegCookie;
    ULONG Components;
    BOOLEAN Running;
} ZK_STATE;

static ZK_STATE gState;
static PFLT_FILTER gFilterHandle = NULL;
static PDEVICE_OBJECT gDeviceObject = NULL;
static PVOID gObRegistration = NULL;
static BOOLEAN gObRegistered = FALSE;
static BOOLEAN gPsNotifyRegistered = FALSE;
static BOOLEAN gCmRegistered = FALSE;
static BOOLEAN gFilterRegistered = FALSE;

/* forward declarations */
DRIVER_INITIALIZE DriverEntry;
static VOID ZkCleanupCallbacks(VOID);
static NTSTATUS ZkFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

/*-----------------------------------------------------------------------------
  tiny string helpers
-----------------------------------------------------------------------------*/
static CHAR ZkUpperA(CHAR c)
{
    if (c >= 'a' && c <= 'z') return (CHAR)(c - 32);
    return c;
}

static WCHAR ZkLowerW(WCHAR c)
{
    if (c >= L'A' && c <= L'Z') return (WCHAR)(c + 32);
    return c;
}

static ULONG ZkStrLenA(const CHAR *s)
{
    ULONG n = 0;
    while (s && s[n]) n++;
    return n;
}

static BOOLEAN ZkEqualA(const CHAR *a, const CHAR *b)
{
    ULONG i = 0;
    while (a[i] && b[i]) {
        if (ZkUpperA(a[i]) != ZkUpperA(b[i])) return FALSE;
        i++;
    }
    return (a[i] == 0 && b[i] == 0);
}

/* kernel-safe case-insensitive wide string equality (no CRT _wcsicmp) */
static BOOLEAN ZkEqualW(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return FALSE;
    while (*a && *b) {
        if (ZkLowerW(*a) != ZkLowerW(*b)) return FALSE;
        a++;
        b++;
    }
    return (*a == 0 && *b == 0);
}

/* match a pattern (no extension) against the 15-char kernel image name */
static BOOLEAN ZkMatchImage(const CHAR *pattern, const CHAR *img)
{
    ULONG i = 0;
    while (pattern[i] != 0) {
        if (i >= 15) return FALSE;
        if (ZkUpperA(pattern[i]) != ZkUpperA(img[i])) return FALSE;
        i++;
    }
    if (i >= 15 || img[i] == 0) return TRUE;
    if (img[i] == '.') return TRUE;   /* pattern "taskmgr" matches "taskmgr.exe" */
    return FALSE;
}

/* case-insensitive substring search inside a counted WCHAR buffer */
static BOOLEAN ZkContainsW(const WCHAR *hay, ULONG hayChars, const WCHAR *needle)
{
    ULONG nlen = 0;
    ULONG i;
    while (needle[nlen] != 0) nlen++;
    if (nlen == 0 || hayChars < nlen) return FALSE;
    for (i = 0; i + nlen <= hayChars; i++) {
        ULONG k = 0;
        while (k < nlen && ZkLowerW(hay[i + k]) == ZkLowerW(needle[k])) k++;
        if (k == nlen) return TRUE;
    }
    return FALSE;
}

/*-----------------------------------------------------------------------------
  list operations
-----------------------------------------------------------------------------*/
static BOOLEAN ZkAddPid(ULONG pid)
{
    ULONG i;
    KIRQL old;
    BOOLEAN ok = FALSE;

    if (pid == 0) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.PidCount; i++) {
        if (gState.Pids[i] == pid) { ok = TRUE; break; }
    }
    if (!ok && gState.PidCount < ZK_MAX_ITEMS) {
        gState.Pids[gState.PidCount++] = pid;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkRemovePid(ULONG pid)
{
    ULONG i;
    KIRQL old;
    BOOLEAN ok = FALSE;

    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.PidCount; i++) {
        if (gState.Pids[i] == pid) {
            gState.Pids[i] = gState.Pids[gState.PidCount - 1];
            gState.PidCount--;
            ok = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkAddAnsiName(CHAR list[ZK_MAX_ITEMS][ZK_NAME_LEN], PULONG count, const CHAR *name)
{
    ULONG i, k;
    KIRQL old;
    BOOLEAN ok = FALSE;

    if (!name || !name[0]) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < *count; i++) {
        if (ZkEqualA(list[i], name)) { ok = TRUE; break; }
    }
    if (!ok && *count < ZK_MAX_ITEMS) {
        for (k = 0; k + 1 < ZK_NAME_LEN && name[k]; k++) list[*count][k] = name[k];
        list[*count][k] = 0;
        (*count)++;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkAddWideName(const WCHAR *text)
{
    ULONG i, k;
    KIRQL old;
    BOOLEAN ok = FALSE;

    if (!text || !text[0]) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.HNameCount; i++) {
        if (ZkEqualW(gState.HNames[i], text)) { ok = TRUE; break; }
    }
    if (!ok && gState.HNameCount < ZK_MAX_ITEMS) {
        for (k = 0; k + 1 < ZK_NAME_LEN && text[k]; k++) gState.HNames[gState.HNameCount][k] = text[k];
        gState.HNames[gState.HNameCount][k] = 0;
        gState.HNameCount++;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkAddWidePath(const WCHAR *text)
{
    ULONG i, k;
    KIRQL old;
    BOOLEAN ok = FALSE;

    if (!text || !text[0]) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.PathCount; i++) {
        if (ZkEqualW(gState.Paths[i], text)) { ok = TRUE; break; }
    }
    if (!ok && gState.PathCount < ZK_MAX_ITEMS) {
        for (k = 0; k + 1 < ZK_PATH_LEN && text[k]; k++) gState.Paths[gState.PathCount][k] = text[k];
        gState.Paths[gState.PathCount][k] = 0;
        gState.PathCount++;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkAddWideRegPath(const WCHAR *text)
{
    ULONG i, k;
    KIRQL old;
    BOOLEAN ok = FALSE;

    if (!text || !text[0]) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.RegCount; i++) {
        if (ZkEqualW(gState.RegPaths[i], text)) { ok = TRUE; break; }
    }
    if (!ok && gState.RegCount < ZK_MAX_ITEMS) {
        for (k = 0; k + 1 < ZK_PATH_LEN && text[k]; k++) gState.RegPaths[gState.RegCount][k] = text[k];
        gState.RegPaths[gState.RegCount][k] = 0;
        gState.RegCount++;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkAddExemptPid(ULONG pid)
{
    ULONG i;
    KIRQL old;
    BOOLEAN ok = FALSE;

    if (pid == 0) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.ExemptCount; i++) {
        if (gState.ExemptPids[i] == pid) { ok = TRUE; break; }
    }
    if (!ok && gState.ExemptCount < ZK_MAX_ITEMS) {
        gState.ExemptPids[gState.ExemptCount++] = pid;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkRemoveExemptPid(ULONG pid)
{
    ULONG i;
    KIRQL old;
    BOOLEAN ok = FALSE;

    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.ExemptCount; i++) {
        if (gState.ExemptPids[i] == pid) {
            gState.ExemptPids[i] = gState.ExemptPids[gState.ExemptCount - 1];
            gState.ExemptCount--;
            ok = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return ok;
}

static BOOLEAN ZkIsExemptPid(ULONG pid)
{
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    if (pid == 0) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.ExemptCount; i++) {
        if (gState.ExemptPids[i] == pid) { hit = TRUE; break; }
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return hit;
}

static BOOLEAN ZkIsCurrentExempt(VOID)
{
    return ZkIsExemptPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId());
}

static BOOLEAN ZkIsProtectedRegPath(const WCHAR *path, ULONG pathChars)
{
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    if (!path || pathChars == 0) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.RegCount && !hit; i++) {
        if (ZkContainsW(path, pathChars, gState.RegPaths[i])) hit = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return hit;
}

static BOOLEAN ZkIsProtectedPid(ULONG pid)
{
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.PidCount; i++) {
        if (gState.Pids[i] == pid) { hit = TRUE; break; }
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return hit;
}

static BOOLEAN ZkIsProtectedImage(const CHAR *img15)
{
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.PNameCount && !hit; i++) {
        if (ZkMatchImage(gState.PNames[i], img15)) hit = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return hit;
}

static BOOLEAN ZkIsBlockedImage(const CHAR *img15)
{
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.BNameCount && !hit; i++) {
        if (ZkMatchImage(gState.BNames[i], img15)) hit = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return hit;
}

static BOOLEAN ZkIsProtectedPath(const WCHAR *path, ULONG pathChars)
{
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    if (!path || pathChars == 0) return FALSE;
    KeAcquireSpinLock(&gState.Lock, &old);
    for (i = 0; i < gState.PathCount && !hit; i++) {
        if (ZkContainsW(path, pathChars, gState.Paths[i])) hit = TRUE;
    }
    KeReleaseSpinLock(&gState.Lock, old);
    return hit;
}

static VOID ZkGetImageName(PEPROCESS proc, CHAR out[16])
{
    const UCHAR *n;
    RtlZeroMemory(out, 16);
    n = (const UCHAR *)PsGetProcessImageFileName(proc);
    if (n) RtlCopyMemory(out, n, 15);
    out[15] = 0;
}

/*-----------------------------------------------------------------------------
  1. ObRegisterCallbacks  (handle protection)
-----------------------------------------------------------------------------*/
static OB_PREOP_CALLBACK_STATUS ZkObPreOperation(PVOID RegistrationContext,
                                                 POB_PRE_OPERATION_INFORMATION Info)
{
    ACCESS_MASK strip = 0;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (Info->KernelHandle) return OB_PREOP_SUCCESS;

    if (Info->ObjectType == *PsProcessType) {
        PEPROCESS proc = (PEPROCESS)Info->Object;
        CHAR img[16];
        ULONG pid;

        if (!proc) return OB_PREOP_SUCCESS;
        pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);
        ZkGetImageName(proc, img);

        if (ZkIsProtectedPid(pid) || ZkIsProtectedImage(img)) {
            strip = PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                    PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION |
                    PROCESS_SET_QUOTA | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE;
            Info->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
            Info->Parameters->CreateHandleInformation.OriginalDesiredAccess &= ~strip;
        }
    } else if (Info->ObjectType == *PsThreadType) {
        PETHREAD th = (PETHREAD)Info->Object;
        PEPROCESS proc;
        CHAR img[16];
        ULONG pid;

        if (!th) return OB_PREOP_SUCCESS;
        proc = IoThreadToProcess(th);
        if (!proc) return OB_PREOP_SUCCESS;
        pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);
        ZkGetImageName(proc, img);

        if (ZkIsProtectedPid(pid) || ZkIsProtectedImage(img)) {
            strip = THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT |
                    THREAD_SET_INFORMATION | THREAD_SET_LIMITED_INFORMATION |
                    THREAD_IMPERSONATE | THREAD_DIRECT_IMPERSONATION;
            Info->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
            Info->Parameters->CreateHandleInformation.OriginalDesiredAccess &= ~strip;
        }
    }

    return OB_PREOP_SUCCESS;
}

/*-----------------------------------------------------------------------------
  2. process creation blocking
-----------------------------------------------------------------------------*/
static VOID ZkProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    CHAR img[16];

    UNREFERENCED_PARAMETER(ProcessId);

    if (CreateInfo == NULL) return;      /* exit notification - ignore */

    ZkGetImageName(Process, img);
    if (ZkIsBlockedImage(img)) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    }
}

/*-----------------------------------------------------------------------------
  3. registry protection
-----------------------------------------------------------------------------*/
static NTSTATUS ZkRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID keyObject = NULL;
    PCUNICODE_STRING keyName = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CallbackContext);

    switch (cls) {
        case RegNtPreDeleteKey:
            keyObject = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
            break;
        case RegNtPreSetValueKey:
            keyObject = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object;
            break;
        case RegNtPreDeleteValueKey:
            keyObject = ((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->Object;
            break;
        case RegNtPreRenameKey:
            keyObject = ((PREG_RENAME_KEY_INFORMATION)Argument2)->Object;
            break;
        default:
            return STATUS_SUCCESS;
    }

    if (!keyObject || !gCmRegistered) return STATUS_SUCCESS;
    if (ZkIsCurrentExempt()) return STATUS_SUCCESS;

    status = CmCallbackGetKeyObjectIDEx(&gState.RegCookie, keyObject, NULL, &keyName, 0);
    if (!NT_SUCCESS(status) || !keyName) return STATUS_SUCCESS;

    if (ZkIsProtectedRegPath(keyName->Buffer, keyName->Length / sizeof(WCHAR))) {
        status = STATUS_ACCESS_DENIED;
    } else {
        status = STATUS_SUCCESS;
    }

    CmCallbackReleaseKeyObjectIDEx(keyName);
    return status;
}

/*-----------------------------------------------------------------------------
  4. minifilter - pre create (deny write/delete on protected paths)
-----------------------------------------------------------------------------*/
static FLT_PREOP_CALLBACK_STATUS ZkPreCreate(PFLT_CALLBACK_DATA Data,
                                             PCFLT_RELATED_OBJECTS FltObjects,
                                             PVOID *CompletionContext)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    BOOLEAN deny = FALSE;
    ACCESS_MASK access;
    ULONG disp;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (ZkIsCurrentExempt()) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    status = FltGetFileNameInformation(Data,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
    if (!NT_SUCCESS(status) || ni == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    FltParseFileNameInformation(ni);

    if (ZkIsProtectedPath(ni->Name.Buffer, ni->Name.Length / sizeof(WCHAR)) &&
        Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        disp = (ULONG)(Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;

        if ((access & (DELETE | WRITE_DAC | WRITE_OWNER | FILE_WRITE_DATA |
                       FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES)) != 0) {
            deny = TRUE;
        }
        if (disp == FILE_DELETE_ON_CLOSE || disp == FILE_OVERWRITE ||
            disp == FILE_OVERWRITE_IF) {
            deny = TRUE;
        }
    }

    FltReleaseFileNameInformation(ni);

    if (deny) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/*-----------------------------------------------------------------------------
  5. minifilter - post directory query (hide entries)
-----------------------------------------------------------------------------*/
static BOOLEAN ZkEntryHidden(PVOID entry, FILE_INFORMATION_CLASS cls)
{
    PWCHAR name = NULL;
    USHORT nameLen = 0;
    ULONG i;
    KIRQL old;
    BOOLEAN hit = FALSE;

    switch (cls) {
        case FileDirectoryInformation:
            name = ((PFILE_DIRECTORY_INFORMATION)entry)->FileName;
            nameLen = ((PFILE_DIRECTORY_INFORMATION)entry)->FileNameLength;
            break;
        case FileFullDirectoryInformation:
            name = ((PFILE_FULL_DIR_INFORMATION)entry)->FileName;
            nameLen = ((PFILE_FULL_DIR_INFORMATION)entry)->FileNameLength;
            break;
        case FileBothDirectoryInformation:
            name = ((PFILE_BOTH_DIR_INFORMATION)entry)->FileName;
            nameLen = ((PFILE_BOTH_DIR_INFORMATION)entry)->FileNameLength;
            break;
        case FileNamesInformation:
            name = ((PFILE_NAMES_INFORMATION)entry)->FileName;
            nameLen = ((PFILE_NAMES_INFORMATION)entry)->FileNameLength;
            break;
        case FileIdBothDirectoryInformation:
            name = ((PFILE_ID_BOTH_DIR_INFORMATION)entry)->FileName;
            nameLen = ((PFILE_ID_BOTH_DIR_INFORMATION)entry)->FileNameLength;
            break;
        case FileIdFullDirectoryInformation:
            name = ((PFILE_ID_FULL_DIR_INFORMATION)entry)->FileName;
            nameLen = ((PFILE_ID_FULL_DIR_INFORMATION)entry)->FileNameLength;
            break;
        default:
            return FALSE;
    }

    if (!name || nameLen == 0) return FALSE;

    {
        ULONG chars = nameLen / sizeof(WCHAR);
        KeAcquireSpinLock(&gState.Lock, &old);
        for (i = 0; i < gState.HNameCount && !hit; i++) {
            const WCHAR *pat = gState.HNames[i];
            ULONG plen = 0;
            BOOLEAN star = FALSE;

            while (pat[plen] != 0) plen++;
            if (plen == 0) continue;
            if (pat[plen - 1] == L'*') { star = TRUE; plen--; }
            if (plen == 0 || chars < plen) continue;

            {
                ULONG k = 0;
                while (k < plen && ZkLowerW(name[k]) == ZkLowerW(pat[k])) k++;
                if (k == plen && (star || chars == plen)) hit = TRUE;
            }
        }
        KeReleaseSpinLock(&gState.Lock, old);
    }

    return hit;
}

static FLT_POSTOP_CALLBACK_STATUS ZkPostDirectory(PFLT_CALLBACK_DATA Data,
                                                  PCFLT_RELATED_OBJECTS FltObjects,
                                                  PVOID CompletionContext,
                                                  FLT_POST_OPERATION_FLAGS Flags)
{
    PVOID buffer;
    ULONG length;
    FILE_INFORMATION_CLASS cls;
    PVOID cur;
    PVOID prev = NULL;
    PVOID newFirst;
    BOOLEAN firstKept = FALSE;
    ULONG guard = 8192;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status)) return FLT_POSTOP_FINISHED_PROCESSING;
    if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY) return FLT_POSTOP_FINISHED_PROCESSING;
    if (gState.HNameCount == 0) return FLT_POSTOP_FINISHED_PROCESSING;

    buffer = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.DirectoryBuffer;
    length = (ULONG)Data->IoStatus.Information;
    cls = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;

    if (buffer == NULL || length == 0) return FLT_POSTOP_FINISHED_PROCESSING;

    __try {
        cur = buffer;
        newFirst = buffer;

        while (cur != NULL && guard > 0) {
            ULONG nextOff = *(PULONG)cur;
            PVOID next = nextOff ? (PVOID)((PUCHAR)cur + nextOff) : NULL;

            if (ZkEntryHidden(cur, cls)) {
                if (prev != NULL) {
                    /* prev must jump over cur to next: offset is relative to prev */
                    *(PULONG)prev = (next != NULL)
                        ? (ULONG)((PUCHAR)next - (PUCHAR)prev)
                        : 0;
                } else {
                    newFirst = next;
                }
            } else {
                if (!firstKept) { firstKept = TRUE; newFirst = cur; }
                prev = cur;
            }

            guard--;
            if (next == NULL) break;
            cur = next;
        }

        if (newFirst != buffer) {
            if (newFirst == NULL) {
                Data->IoStatus.Information = 0;
            } else {
                ULONG skip = (ULONG)((PUCHAR)newFirst - (PUCHAR)buffer);
                if (skip < length) {
                    RtlMoveMemory(buffer, newFirst, length - skip);
                    Data->IoStatus.Information = length - skip;
                } else {
                    Data->IoStatus.Information = 0;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        /* leave the buffer untouched on any fault */
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* deny delete / rename / hardlink on protected paths via SET_INFORMATION */
static FLT_PREOP_CALLBACK_STATUS ZkPreSetInformation(PFLT_CALLBACK_DATA Data,
                                                     PCFLT_RELATED_OBJECTS FltObjects,
                                                     PVOID *CompletionContext)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    BOOLEAN deny = FALSE;
    ULONG ic;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (ZkIsCurrentExempt()) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ic = (ULONG)Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    /* 10=FileRenameInformation 11=FileLinkInformation 13=FileDispositionInformation
       64=FileDispositionInformationEx 65=FileRenameInformationEx */
    if (!(ic == 10 || ic == 11 || ic == 13 || ic == 64 || ic == 65)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
    if (!NT_SUCCESS(status) || ni == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    FltParseFileNameInformation(ni);
    if (ZkIsProtectedPath(ni->Name.Buffer, ni->Name.Length / sizeof(WCHAR))) {
        deny = TRUE;
    }
    FltReleaseFileNameInformation(ni);

    if (deny) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS ZkInstanceSetup(PCFLT_RELATED_OBJECTS FltObjects,
                                FLT_INSTANCE_SETUP_FLAGS Flags,
                                ULONG VolumeDeviceType,
                                FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}

static NTSTATUS ZkInstanceQueryTeardown(PCFLT_RELATED_OBJECTS FltObjects,
                                        FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static VOID ZkInstanceTeardownStart(PCFLT_RELATED_OBJECTS FltObjects,
                                    FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

static VOID ZkInstanceTeardownComplete(PCFLT_RELATED_OBJECTS FltObjects,
                                       FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

static const FLT_OPERATION_REGISTRATION ZkCallbacks[] = {
    { IRP_MJ_CREATE, 0, ZkPreCreate, NULL },
    { IRP_MJ_SET_INFORMATION, 0, ZkPreSetInformation, NULL },
    { IRP_MJ_DIRECTORY_CONTROL, 0, NULL, ZkPostDirectory },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION ZkFilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    ZkCallbacks,
    ZkFilterUnload,
    ZkInstanceSetup,
    ZkInstanceQueryTeardown,
    ZkInstanceTeardownStart,
    ZkInstanceTeardownComplete,
    NULL,
    NULL,
    NULL,
    NULL
};

/*-----------------------------------------------------------------------------
  6. kill by image name (ZwQuerySystemInformation based)
-----------------------------------------------------------------------------*/
typedef struct _ZK_SPI {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} ZK_SPI;

static ULONG ZkKillByImage(const CHAR *pattern)
{
    ULONG bufSize = 0x100000;
    ULONG needed = 0;
    ULONG kills = 0;
    PVOID buf = NULL;
    NTSTATUS st;

    buf = ExAllocatePoolWithTag(NonPagedPool, bufSize, 'hSkZ');
    if (!buf) return 0;

    st = ZwQuerySystemInformation(5 /* SystemProcessInformation */, buf, bufSize, &needed);
    if (st == STATUS_INFO_LENGTH_MISMATCH) {
        ExFreePoolWithTag(buf, 'hSkZ');
        bufSize = needed + 0x10000;
        buf = ExAllocatePoolWithTag(NonPagedPool, bufSize, 'hSkZ');
        if (!buf) return 0;
        st = ZwQuerySystemInformation(5, buf, bufSize, &needed);
    }

    if (NT_SUCCESS(st)) {
        ZK_SPI *spi = (ZK_SPI *)buf;
        ULONG guard = 4096;

        while (spi != NULL && guard > 0) {
            if (spi->ImageName.Buffer != NULL && spi->ImageName.Length > 0) {
                ULONG chars = spi->ImageName.Length / sizeof(WCHAR);
                ULONG k = 0;
                BOOLEAN match = TRUE;

                while (pattern[k] != 0) {
                    WCHAR c;
                    if (k >= chars || k >= 15) { match = FALSE; break; }
                    c = spi->ImageName.Buffer[k];
                    if (ZkUpperA((CHAR)(c < 128 ? c : '?')) != ZkUpperA(pattern[k])) {
                        match = FALSE;
                        break;
                    }
                    k++;
                }
                if (match && k < chars) {
                    WCHAR tail = spi->ImageName.Buffer[k];
                    if (tail != 0 && tail != L'.') match = FALSE;
                }
                if (match) {
                    PEPROCESS proc = NULL;
                    if (NT_SUCCESS(PsLookupProcessByProcessId(spi->UniqueProcessId, &proc))) {
                        if (NT_SUCCESS(ZwTerminateProcess(proc, STATUS_SUCCESS))) kills++;
                        ObDereferenceObject(proc);
                    }
                }
            }

            guard--;
            if (spi->NextEntryOffset == 0) break;
            spi = (ZK_SPI *)((PUCHAR)spi + spi->NextEntryOffset);
        }
    }

    ExFreePoolWithTag(buf, 'hSkZ');
    return kills;
}

/*-----------------------------------------------------------------------------
  7. control device
-----------------------------------------------------------------------------*/
static NTSTATUS ZkCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static VOID ZkCopyWideFromRequest(const ZK_STRING_REQUEST *req, ULONG inLen, WCHAR *dst, ULONG dstChars)
{
    ULONG i;
    ULONG maxChars = (inLen / sizeof(WCHAR));
    if (maxChars > ZK_PATH_LEN) maxChars = ZK_PATH_LEN;
    if (maxChars > dstChars - 1) maxChars = dstChars - 1;

    for (i = 0; i < maxChars; i++) {
        dst[i] = req->Text[i];
        if (dst[i] == 0) break;
    }
    dst[i] = 0;
    dst[dstChars - 1] = 0;
}

static NTSTATUS ZkDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID inBuf = Irp->AssociatedIrp.SystemBuffer;
    PVOID outBuf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (code) {

    case ZK_CTL(ZK_FN_VERSION):
    case ZK_CTL(ZK_FN_STATUS): {
        ZK_STATUS *st;
        if (outLen < sizeof(ZK_STATUS) || outBuf == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = (ZK_STATUS *)outBuf;
        st->Version        = ZK_VERSION;
        st->ProtectedPids  = gState.PidCount;
        st->ProtectedNames = gState.PNameCount;
        st->BlockedNames   = gState.BNameCount;
        st->ProtectedPaths = gState.PathCount;
        st->HiddenNames    = gState.HNameCount;
        st->Components     = gState.Components;
        st->Reserved       = gState.RegCount;
        info = sizeof(ZK_STATUS);
        break;
    }

    case ZK_CTL(ZK_FN_PROTECT_PID):
    case ZK_CTL(ZK_FN_UNPROTECT_PID):
    case ZK_CTL(ZK_FN_ALLOW_PID):
    case ZK_CTL(ZK_FN_DISALLOW_PID): {
        ZK_PID_REQUEST *pr;
        if (inLen < sizeof(ULONG) || inBuf == NULL) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        pr = (ZK_PID_REQUEST *)inBuf;
        if (code == ZK_CTL(ZK_FN_PROTECT_PID)) {
            status = ZkAddPid(pr->Pid) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        } else if (code == ZK_CTL(ZK_FN_UNPROTECT_PID)) {
            status = ZkRemovePid(pr->Pid) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        } else if (code == ZK_CTL(ZK_FN_ALLOW_PID)) {
            status = ZkAddExemptPid(pr->Pid) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        } else {
            status = ZkRemoveExemptPid(pr->Pid) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case ZK_CTL(ZK_FN_PROTECT_NAME):
    case ZK_CTL(ZK_FN_BLOCK_NAME):
    case ZK_CTL(ZK_FN_PROTECT_PATH):
    case ZK_CTL(ZK_FN_PROTECT_REG):
    case ZK_CTL(ZK_FN_HIDE_NAME): {
        ZK_STRING_REQUEST *sr;
        WCHAR tmp[ZK_PATH_LEN + 1];
        CHAR ansi[ZK_NAME_LEN];

        if (inLen < sizeof(WCHAR) || inBuf == NULL) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        sr = (ZK_STRING_REQUEST *)inBuf;
        RtlZeroMemory(tmp, sizeof(tmp));
        ZkCopyWideFromRequest(sr, inLen, tmp, ZK_PATH_LEN + 1);

        if (code == ZK_CTL(ZK_FN_PROTECT_PATH)) {
            status = ZkAddWidePath(tmp) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        } else if (code == ZK_CTL(ZK_FN_PROTECT_REG)) {
            status = ZkAddWideRegPath(tmp) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        } else if (code == ZK_CTL(ZK_FN_HIDE_NAME)) {
            status = ZkAddWideName(tmp) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        } else {
            ULONG i;
            RtlZeroMemory(ansi, sizeof(ansi));
            for (i = 0; i + 1 < ZK_NAME_LEN && tmp[i] != 0; i++) {
                WCHAR c = tmp[i];
                if (c >= L'a' && c <= L'z') c = (WCHAR)(c - 32);
                ansi[i] = (c < 128) ? (CHAR)c : '?';
            }
            ansi[i] = 0;

            if (code == ZK_CTL(ZK_FN_PROTECT_NAME)) {
                status = ZkAddAnsiName(gState.PNames, &gState.PNameCount, ansi)
                             ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            } else {
                status = ZkAddAnsiName(gState.BNames, &gState.BNameCount, ansi)
                             ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            }
        }
        break;
    }

    case ZK_CTL(ZK_FN_CLEAR): {
        KIRQL old;
        KeAcquireSpinLock(&gState.Lock, &old);
        gState.PidCount = 0;
        gState.PNameCount = 0;
        gState.BNameCount = 0;
        gState.HNameCount = 0;
        gState.PathCount = 0;
        gState.RegCount = 0;
        KeReleaseSpinLock(&gState.Lock, old);
        break;
    }

    case ZK_CTL(ZK_FN_READ): {
        ZK_RW_HEADER *rw;
        if (inLen < sizeof(ZK_RW_HEADER) || inBuf == NULL) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        rw = (ZK_RW_HEADER *)inBuf;
        if (rw->Size == 0 || rw->Size > ZK_MAX_RW || outLen < rw->Size) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (rw->Address < (ULONG64)(ULONG_PTR)MmSystemRangeStart) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        __try {
            RtlCopyMemory(outBuf, (PVOID)(ULONG_PTR)rw->Address, rw->Size);
            info = rw->Size;
            status = STATUS_SUCCESS;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = STATUS_ACCESS_VIOLATION;
        }
        break;
    }

    case ZK_CTL(ZK_FN_WRITE): {
        ZK_RW_HEADER *rw;
        PUCHAR data;
        if (inLen < sizeof(ZK_RW_HEADER) || inBuf == NULL) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        rw = (ZK_RW_HEADER *)inBuf;
        if (rw->Size == 0 || rw->Size > ZK_MAX_RW ||
            inLen < sizeof(ZK_RW_HEADER) + rw->Size) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (rw->Address < (ULONG64)(ULONG_PTR)MmSystemRangeStart) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        data = (PUCHAR)inBuf + sizeof(ZK_RW_HEADER);
        __try {
            RtlCopyMemory((PVOID)(ULONG_PTR)rw->Address, data, rw->Size);
            status = STATUS_SUCCESS;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            status = STATUS_ACCESS_VIOLATION;
        }
        break;
    }

    case ZK_CTL(ZK_FN_TERMINATE): {
        ZK_PID_REQUEST *pr;
        PEPROCESS proc = NULL;
        if (inLen < sizeof(ULONG) || inBuf == NULL) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        pr = (ZK_PID_REQUEST *)inBuf;
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pr->Pid, &proc);
        if (NT_SUCCESS(status)) {
            status = ZwTerminateProcess(proc, STATUS_SUCCESS);
            ObDereferenceObject(proc);
        }
        break;
    }

    case ZK_CTL(ZK_FN_KILL_NAME): {
        ZK_STRING_REQUEST *sr;
        WCHAR tmp[ZK_PATH_LEN + 1];
        CHAR ansi[ZK_NAME_LEN];
        ULONG i;

        if (inLen < sizeof(WCHAR) || inBuf == NULL) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        sr = (ZK_STRING_REQUEST *)inBuf;
        RtlZeroMemory(tmp, sizeof(tmp));
        ZkCopyWideFromRequest(sr, inLen, tmp, ZK_PATH_LEN + 1);

        RtlZeroMemory(ansi, sizeof(ansi));
        for (i = 0; i + 1 < ZK_NAME_LEN && tmp[i] != 0; i++) {
            WCHAR c = tmp[i];
            if (c >= L'a' && c <= L'z') c = (WCHAR)(c - 32);
            ansi[i] = (c < 128) ? (CHAR)c : '?';
        }
        ansi[i] = 0;

        info = ZkKillByImage(ansi);
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/*-----------------------------------------------------------------------------
  8. lifecycle
-----------------------------------------------------------------------------*/
static VOID ZkCleanupCallbacks(VOID)
{
    if (gObRegistered && gObRegistration) {
        ObUnRegisterCallbacks(gObRegistration);
        gObRegistration = NULL;
        gObRegistered = FALSE;
    }
    if (gPsNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(ZkProcessNotify, TRUE);
        gPsNotifyRegistered = FALSE;
    }
    if (gCmRegistered) {
        CmUnRegisterCallback(gState.RegCookie);
        gCmRegistered = FALSE;
    }
}

static NTSTATUS ZkFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    ZkCleanupCallbacks();

    if (gDeviceObject != NULL) {
        UNICODE_STRING symName;
        RtlInitUnicodeString(&symName, ZK_SYMLINK_NAME);
        IoDeleteSymbolicLink(&symName);
        IoDeleteDevice(gDeviceObject);
        gDeviceObject = NULL;
    }

    if (gFilterRegistered && gFilterHandle != NULL) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
        gFilterRegistered = FALSE;
    }

    return STATUS_SUCCESS;
}

static VOID ZkDriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    ZkFilterUnload(0);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING devName;
    UNICODE_STRING symName;
    UNICODE_STRING altitude;
    UNICODE_STRING regAltitude;
    OB_CALLBACK_REGISTRATION obReg;
    OB_OPERATION_REGISTRATION opReg[2];

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&gState, sizeof(gState));
    KeInitializeSpinLock(&gState.Lock);

    /* ---- minifilter ---- */
    status = FltRegisterFilter(DriverObject, &ZkFilterRegistration, &gFilterHandle);
    if (NT_SUCCESS(status)) {
        gFilterRegistered = TRUE;
        status = FltStartFiltering(gFilterHandle);
        if (NT_SUCCESS(status)) {
            gState.Components |= ZKC_FILTER;
        } else {
            FltUnregisterFilter(gFilterHandle);
            gFilterHandle = NULL;
            gFilterRegistered = FALSE;
        }
    }

    /* ---- Ob callbacks ---- */
    RtlZeroMemory(opReg, sizeof(opReg));
    opReg[0].ObjectType = PsProcessType;
    opReg[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opReg[0].PreOperation = ZkObPreOperation;
    opReg[0].PostOperation = NULL;
    opReg[1].ObjectType = PsThreadType;
    opReg[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opReg[1].PreOperation = ZkObPreOperation;
    opReg[1].PostOperation = NULL;

    RtlInitUnicodeString(&altitude, L"321000");
    RtlZeroMemory(&obReg, sizeof(obReg));
    obReg.Version = OB_FLT_REGISTRATION_VERSION;
    obReg.OperationRegistrationCount = 2;
    obReg.Altitude = altitude;
    obReg.RegistrationContext = NULL;
    obReg.OperationRegistration = opReg;

    status = ObRegisterCallbacks(&obReg, &gObRegistration);
    if (NT_SUCCESS(status)) {
        gObRegistered = TRUE;
        gState.Components |= ZKC_OB;
    }

    /* ---- process creation notify ---- */
    status = PsSetCreateProcessNotifyRoutineEx(ZkProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        gPsNotifyRegistered = TRUE;
        gState.Components |= ZKC_PSNOTIFY;
    }

    /* ---- registry callback ---- */
    RtlInitUnicodeString(&regAltitude, L"380000");
    status = CmRegisterCallbackEx(ZkRegistryCallback, &regAltitude,
                                  DriverObject, NULL, &gState.RegCookie, NULL);
    if (NT_SUCCESS(status)) {
        gCmRegistered = TRUE;
        gState.Components |= ZKC_CM;
    }

    /* ---- control device ---- */
    RtlInitUnicodeString(&devName, ZK_DEVICE_NAME);
    status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &gDeviceObject);
    if (!NT_SUCCESS(status)) {
        ZkCleanupCallbacks();
        if (gFilterRegistered && gFilterHandle) FltUnregisterFilter(gFilterHandle);
        return status;
    }

    RtlInitUnicodeString(&symName, ZK_SYMLINK_NAME);
    IoCreateSymbolicLink(&symName, &devName);

    DriverObject->MajorFunction[IRP_MJ_CREATE] = ZkCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ZkCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ZkDeviceControl;
    DriverObject->DriverUnload = ZkDriverUnload;

    gState.Components |= ZKC_DEVICE;
    gState.Running = TRUE;

    return STATUS_SUCCESS;
}

#pragma warning(pop)
