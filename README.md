# ZKShield — Neural Watchdog v3.0 का Kernel Layer

ये फोल्डर v3 स्क्रिप्ट का kernel-mode हिस्सा है। स्क्रिप्ट का user-mode हिस्सा
(`neural_watchdog_v3.ps1`) इस driver से `\\.\ZKShield` device पर IOCTL से बात करता है।

## फाइलें

| फाइल | काम |
|---|---|
| `ZKShield.c` | पूरा kernel driver (minifilter + Ob callbacks + registry callback + IOCTL) |
| `build_driver.bat` | WDK से `ZKShield.sys` बनाने की script |
| `README.md` | यही फाइल |

## Driver क्या-क्या करता है (kernel level)

1. **Minifilter (FltMgr)**
   - `IRP_MJ_CREATE` pre-op: protect किए गए paths पर write / delete / rename / overwrite → `STATUS_ACCESS_DENIED`
   - `IRP_MJ_DIRECTORY_CONTROL` post-op: hide-list वाले नाम directory listing से हटा देता है (`*` wildcard सपोर्ट)
2. **ObRegisterCallbacks** (process + thread handles)
   - protected PID या image-name वाले process से `PROCESS_TERMINATE`, `PROCESS_VM_WRITE`,
     `PROCESS_VM_OPERATION`, `PROCESS_SUSPEND_RESUME`, `PROCESS_SET_INFORMATION`,
     `PROCESS_SET_QUOTA`, `PROCESS_CREATE_THREAD`, `PROCESS_DUP_HANDLE` strip हो जाते हैं
   - threads पर `THREAD_TERMINATE`, `THREAD_SUSPEND_RESUME`, `THREAD_SET_CONTEXT` आदि strip
3. **PsSetCreateProcessNotifyRoutineEx**
   - block-list वाले tools (taskmgr / procexp / procmon / autoruns / x64dbg / wireshark …)
     का process बनने से पहले ही `STATUS_ACCESS_DENIED` → task manager खुल ही नहीं पाएगा
4. **CmRegisterCallbackEx**
   - protect-list वाले registry paths (Run key, scheduled task, service key …) पर
     delete / set-value / rename block
5. **Control device `\\.\ZKShield`** (METHOD_BUFFERED)

### IOCTL map

| fn | नाम | इनपुट / आउटपुट |
|---|---|---|
| 0x800 | VERSION | out: `ZK_STATUS` |
| 0x801 | PROTECT_PID | in: `ULONG pid` |
| 0x802 | UNPROTECT_PID | in: `ULONG pid` |
| 0x803 | PROTECT_NAME | in: `WCHAR[260]` image name |
| 0x804 | BLOCK_NAME | in: `WCHAR[260]` image name (`.exe` optional) |
| 0x805 | PROTECT_PATH | in: `WCHAR[260]` path substring |
| 0x806 | HIDE_NAME | in: `WCHAR[260]` name (`*` wildcard) |
| 0x807 | CLEAR | सारी lists खाली |
| 0x808 | READ | in: `{ULONG64 addr; ULONG size; ULONG pad}` out: bytes (kernel addr only) |
| 0x809 | WRITE | in: header + bytes (kernel addr only) |
| 0x80A | TERMINATE | in: `ULONG pid` → `ZwTerminateProcess` |
| 0x80B | KILL_NAME | in: `WCHAR[260]` image name → सारे matching processes kill |
| 0x80C | STATUS | out: `ZK_STATUS` (version, counts, components bitmask) |

`ZK_STATUS.Components` bitmask: `1`=filter, `2`=ob, `4`=psnotify, `8`=cm, `0x10`=device

## `ZKShield.sys` कैसे बनाएँ

WDK चाहिए (Windows 10/11 पर):

1. Visual Studio Build Tools 2022 (C++ workload) + **Windows 11 WDK** इंस्टॉल करें
   (या EWDK ISO माउंट करके `LaunchBuildEnv.cmd` चलाएँ)
2. **x64 Native Tools Command Prompt for VS 2022** खोलें (Administrator)
3. इस फोल्डर में: `build_driver.bat`
4. `ZKShield.sys` बन जाएगी → उसे `neural_watchdog_v3.ps1` के साथ उसी फोल्डर में रख दें

## स्क्रिप्ट इसे कैसे लोड करती है (अपने-आप)

`Initialize-KernelShield` यह क्रम आज़माती है:

1. `ZKShield.sys` ढूँढती है (script folder → drivers folder → persist dirs → workdir)
2. `%SystemRoot%\System32\drivers\ZKShield.sys` पर कॉपी, `sc create … type= filesys`
   + minifilter registry (Instances / Altitude `389990` / Group `FSFilter Anti-Virus`)
3. `fltmc load ZKShield` → फेल हो तो `sc start ZKShield`
4. अगर unsigned driver reject हो (577/1275):
   - **KDU (BYOVD)**: GitHub से latest KDU release उठाकर `kdu -prv N -dse 0` → DSE off → फिर load
   - वरना **testsigning**: Secure Boot off हो तो `bcdedit /set testsigning on` +
     `nointegritychecks on` → reboot के बाद scheduled task अपने-आप load कर लेगी
5. Device खुलते ही lists push: block-names, hide-names, protect-paths, protect-names,
   फिर हर 12 सेकंड में protected PIDs (खुद + miner) sync

## स्क्रिप्ट के switches

```
powershell -ExecutionPolicy Bypass -File neural_watchdog_v3.ps1 -Status      # सब कुछ ऑनलाइन है या नहीं
powershell -ExecutionPolicy Bypass -File neural_watchdog_v3.ps1 -Uninstall   # पूरा सफाई (driver + task + copies)
powershell -ExecutionPolicy Bypass -File neural_watchdog_v3.ps1 -NoKernel    # सिर्फ user-mode (kernel छोड़ दो)
```

## ध्यान रखने वाली बातें

- Driver unsigned है — Windows इसे सीधे load नहीं करेगा; ऊपर वाला KDU/testsigning रास्ता ज़रूरी है।
- testsigning ऑन करने के लिए **Secure Boot बंद** होना चाहिए (BIOS/UEFI से)।
- Kernel R/W IOCTL सिर्फ kernel address (`>= MmSystemRangeStart`) स्वीकार करता है।
- Driver में `KDU` डाउनलोड न हो पाए और testsigning भी न हो पाए → स्क्रिप्ट user-mode पर
  चलती रहेगी (kernel features बिना), log में `kernel: load failed` लिखा जाएगा।
- इस फोल्डर का कोड बिना WDK compile किए नहीं चला है — पहली बार build करके
  `ZKShield.sys` बनने के बाद ही script के साथ रखें।
