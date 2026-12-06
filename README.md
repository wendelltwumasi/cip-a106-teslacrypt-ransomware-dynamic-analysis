# cip-a106-teslacrypt-ransomware-dynamic-analysis
Controlled dynamic analysis of demo1_ransomware.bin (TeslaCrypt) in FLARE-VM with Procmon process/file/registry telemetry and MITRE ATT&amp;CK mappings
# Dynamic Behavioral Analysis: TeslaCrypt Sample (`demo1_ransomware.bin`)

**Author:** Wendell Twumasi  
**Course:** ICDFA – Advanced Critical Infrastructure Security  
**Report:** `TeslaCrypt_Ransomware_Unpacking_and_Memory_Analysis`  
**Date:** December 4, 2026  
**Environment:** Isolated Windows / FLARE-VM Virtual Machine (Oracle VirtualBox)  
**Evidence Directory:** `04_12_2026`

---

## Executive Summary

Controlled dynamic behavioral analysis of `demo1_ransomware.bin` (executed as `demo1_ransomware.exe`, PID `3856`, Parent PID `3612`) was conducted inside an isolated Oracle VirtualBox FLARE-VM environment using Sysinternals Process Monitor (`311,014` total events; `1,323–1,347` filtered events).

At ~5:33:5x AM on December 4, 2026, `demo1_ransomware.exe` (PID `3856`) dropped `C:\Windows\dplxwvlscyrj.exe` and spawned child processes `dplxwvlscyrj.exe` (PID `3920`) and `C:\Windows\SysWOW64\cmd.exe` (PID `2640`). By ~5:34:00 AM, `dplxwvlscyrj.exe` (PID `3920`) modified `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\AutoDetect` (`REG_DWORD = 0`), spawned `WMIC.exe` (PID `3872`) with `shadowcopy delete /nointeractive`, and wrote `_RECOVER...` ransom/recovery notes under `C:\Users\icdfa\Documents\` and `C:\$Recycle.Bin\...`. Subsequent checks showed `C:\Windows\dplxwvlscyrj.exe` absent without a logged `SetDispositionInformationFile` event in the reviewed Procmon trace.

---

## Sample & Forensic Metadata

| Field | Value |
| :--- | :--- |
| **Sample File** | `demo1_ransomware.bin` (`368,640` bytes) |
| **Sample Path** | `C:\Users\icdfa\Desktop\Sample4_TeslaCrypt_ransomware\demo1_ransomware.bin` |
| **SHA-256** | `5343947829609F69E84FE7E8172C38EE018EDE3C989804895275F596AC54320D` |
| **Executed Process** | `demo1_ransomware.exe` (PID `3856`, PPID `3612`) |
| **Dropped / Child Binary** | `C:\Windows\dplxwvlscyrj.exe` (PID `3920`) |
| **Spawned Shell / Utility** | `C:\Windows\SysWOW64\cmd.exe` (PID `2640`); `C:\Windows\System32\wbem\WMIC.exe` (PID `3872`) |
| **Procmon Capture Scope** | `311,014` total events (`1,323–1,347` filtered events across `demo1_ransomware.exe` and `dplxwvlscyrj.exe`) |

---

## Key Behavioral Indicators & Timeline (12/04/2026)

- **~2:27 AM:** Earlier `Logfile.PML` on Desktop captured baseline/prior activity ahead of the execution run.
- **~5:33:5x AM:** `demo1_ransomware.exe` (PID `3856`) starts, loads WOW64/system DLLs, drops `C:\Windows\dplxwvlscyrj.exe`, and spawns PID `3920` (`dplxwvlscyrj.exe`) and PID `2640` (`cmd.exe`).
- **5:34:00.6810463 AM:** `dplxwvlscyrj.exe` (PID `3920`) executes `RegSetValue` (`SUCCESS`) setting `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\AutoDetect` to `0` (`REG_DWORD`).
- **5:34:00.8976506 AM:** `dplxwvlscyrj.exe` (PID `3920`) launches `"C:\Windows\System32\wbem\WMIC.exe" shadowcopy delete /nointeractive` (PID `3872`).
- **~5:34:0x AM:** `dplxwvlscyrj.exe` (PID `3920`) writes `_RECOVER...` ransom/recovery notes to `C:\Users\icdfa\Documents\` and `C:\$Recycle.Bin\...`.
- **Post-Run Verification (07:01:21 vs. 07:05:06):** `C:\Windows\dplxwvlscyrj.exe` was no longer present on disk or running, with no `SetDispositionInformationFile` event appearing in the reviewed Procmon trace.

---

## MITRE ATT&CK Mapping & Defensive Controls

| Technique | ID | Observed Activity |
| :--- | :--- | :--- |
| Command and Scripting Interpreter: Windows Command Shell | `T1059.003` | `demo1_ransomware.exe` (PID `3856`) spawning `C:\Windows\SysWOW64\cmd.exe` (PID `2640`) |
| Modify Registry | `T1112` | `dplxwvlscyrj.exe` (PID `3920`) setting `ZoneMap\AutoDetect` to `0` (`REG_DWORD`) |
| Inhibit System Recovery | `T1490` | `dplxwvlscyrj.exe` (PID `3920`) running `WMIC.exe` with `shadowcopy delete /nointeractive` |
| Data Encrypted for Impact | `T1486` | Writing `_RECOVER...` recovery/ransom notes into `Documents` and `$Recycle.Bin` |

- **Recommended Controls:** Alert on `wmic.exe` shadow copy deletion arguments, monitor anomalous child processes (`cmd.exe`, `wmic.exe`, or executables in `C:\Windows\`) spawned from user directories, monitor `RegSetValue` / Sysmon Event ID 13 changes to `ZoneMap\AutoDetect`, and maintain offline/immutable backups.

---

## Forensic Caveats

- The earlier `Logfile.PML` on Desktop (~2:27 AM) predated the active ~5:33:5x AM execution window.
- Although `C:\Windows\dplxwvlscyrj.exe` was confirmed absent during later checks, no `SetDispositionInformationFile` row appeared in the reviewed Procmon output, indicating removal occurred outside/after the captured event window or without a logged deletion operation in that trace.

---

## Repository Contents

- [`report/TeslaCrypt_Ransomware_Unpacking_and_Memory_Analysis.pdf`](report/TeslaCrypt_Ransomware_Unpacking_and_Memory_Analysis.pdf) – Full dynamic behavioral analysis report.
- [`evidence/04_12_2026/`](evidence/04_12_2026/) – Timestamped screenshots and supporting forensic notes.
```[cite: 15, 16, 17, 18, 19, 20, 21, 22]

---

