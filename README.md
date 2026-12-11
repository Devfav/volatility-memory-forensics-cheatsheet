# Volatility 2.6 Memory Forensics Triage Cheat Sheet

A plain-English routine for the first look at a Windows memory dump with Volatility 2.6, with what each command means and what to look for.

I wrote this while learning memory forensics in my cybersecurity program at Loyalist College. The goal is to be able to answer two questions for every command: what does it do, and why does it matter?

## How a command is built

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 pslist
```

| Part | Meaning |
|---|---|
| `.\vol2.exe` | Run Volatility 2 from the current folder in PowerShell. The `.\` is required. |
| `-f memory.vmem` | **f**ile: the memory dump to analyse. A full path works too. |
| `--profile=WinXPSP3x86` | The Windows version the dump came from. Volatility needs it to read memory correctly. |
| `pslist` | The plugin, which is the question being asked. |

The memory dump is a separate big file (for example `.vmem`, `.raw`, `.mem`). Volatility is only the tool that reads it.

## The triage routine

Work in this order: system, programs, hidden programs, network, injection, then registry and files.

| Step | Command | Plain meaning |
|---|---|---|
| 1 | `imageinfo` | Which Windows is this? Gives the profile. |
| 2 | `pslist` | What programs (processes) were running? |
| 3 | `pstree` | Who started whom? The same list as a family tree. |
| 4 | `psscan` | Anything hidden or already closed? Scans raw memory. |
| 5 | `psxview` | Cross checks several process lists to expose hiding. |
| 6 | `cmdline` | The exact command and path each process started with. |
| 7 | `dlllist -p PID` | The libraries (DLLs) one process loaded. |
| 8 | `connections` or `netscan` | Network connections and who owned them. |
| 9 | `malfind` | Code injected into other processes. |
| 10 | `hivelist`, `printkey` | The registry, such as hostname and time zone. |
| 11 | `hashdump`, `userassist` | Accounts and hashes, and programs the user launched. |
| 12 | `cmdscan` or `consoles` | What was typed in a command prompt. |
| 13 | `filescan`, `dumpfiles`, `procdump`, `memdump` | Find and save files and process memory. |

## Each step in detail

### 1. imageinfo: identify the profile

```
.\vol2.exe -f memory.vmem imageinfo
```

* Lists suggested profiles. When there are several, read the `Image Type (Service Pack)` line to choose. Service Pack 3 on 32 bit Windows XP means `WinXPSP3x86`.
* `Image date and time` is when the dump was captured. Use it as the anchor for a timeline.
* No profile is added to this command. Every command after it needs one.

### 2. pslist: what was running

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 pslist
```

* **PID** is the process ID, the process's own number.
* **PPID** is the parent process ID, the number of the process that started it. If a process has PID 500 and PPID 400, process 400 started it.
* Check the Start column. Something that started long after the rest deserves attention.

### 3. pstree: who started whom

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 pstree
```

* More dots in front of a name means a deeper child.
* Compare against what is normal (see "Know normal" below). A wrong parent is a red flag, such as `cmd.exe` started by `notepad.exe`.

### 4. psscan: hidden and closed processes

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 psscan
```

* `pslist` follows a list that malware can edit. `psscan` scans memory directly, so it finds processes that were removed from the list.
* A value in `Time exited` means the process already closed.

### 5. psxview: cross check

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 psxview
```

* Each column is a different way of finding processes. Normal processes are True almost everywhere.
* A hidden process is False under `pslist` but True under `psscan`.
* Analogy: pslist is the sign in sheet, psscan is a room by room search. Someone in the room who is missing from the sheet is hiding.

### 6. cmdline: how it was started

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 cmdline
```

* Shows the full path and arguments. A trusted name running from a Temp or AppData folder is suspicious.

### 7. dlllist: libraries a process loaded

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 dlllist -p 1928
```

* `-p` selects one process by PID. Look for a file with a strange name or location, such as a `.tmp` file loaded into a system process.

### 8. Network: connections or netscan

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 connections
.\vol2.exe -f memory.vmem --profile=Win7SP1x64 netscan
```

* `connections` is for Windows XP and 2003. `netscan` is for Vista and newer. `connscan` adds closed connections on XP.
* Look at the remote address, the state (`ESTABLISHED` means live) and the Pid. Match the Pid back to `pslist` to find the program.

### 9. malfind: injected code

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 malfind
```

* `PAGE_EXECUTE_READWRITE` means memory that can be written and run. Normal code is not usually both.
* `4d 5a` ("MZ") at the start of a region is the header of a Windows program. A program inside another process is a strong sign of injection.

### 10. Registry: hivelist and printkey

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 hivelist
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 printkey -K "ControlSet001\Control\ComputerName\ComputerName"
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 printkey -K "ControlSet001\Control\TimeZoneInformation"
```

* `hivelist` shows which registry files are in memory. The SYSTEM hive holds the computer name and time zone.
* `-K` is a capital K. Use `ControlSet001`, because a dump has no live `CurrentControlSet` link.

### 11. Accounts and user activity

```
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 hashdump
.\vol2.exe -f memory.vmem --profile=WinXPSP3x86 userassist
```

* `hashdump` lines look like `user:RID:LMhash:NThash:::`. RID 500 is the built in Administrator.
* `userassist` shows programs the user launched, with run counts and last run times.

### 12. Commands typed

```
.\vol2.exe -f win7.raw --profile=Win7SP1x64 cmdscan
```

* Recovers command prompt history. Attackers often start with `whoami`, `net user` and `ipconfig /all`.

### 13. Files and extraction

```
.\vol2.exe -f win7.raw --profile=Win7SP1x64 filescan
.\vol2.exe -f win7.raw --profile=Win7SP1x64 dumpfiles -Q 0x000000003e7a1c20 -D dumpdir
.\vol2.exe -f win7.raw --profile=Win7SP1x64 procdump -p 3120 -D out
.\vol2.exe -f win7.raw --profile=Win7SP1x64 memdump -p 3120 -D out
```

* `filescan` finds files in memory and gives a physical address. `-Q` takes that address and `-D` is the output folder (capital D).
* `procdump` saves a process's program file. `memdump` saves everything the process held in memory.
* Hash the saved file and look the hash up. Never run unknown malware on your own computer.

## Know normal (so you can spot evil)

| Process | Normal pattern |
|---|---|
| `System` | PID 4, no parent |
| `smss.exe` | Started by System |
| `services.exe` | Started by `winlogon.exe` on XP, `wininit.exe` on Vista and newer |
| `lsass.exe` | One copy only. Parent is `winlogon.exe` on XP, `wininit.exe` on Vista and newer |
| `svchost.exe` | Many copies, all started by `services.exe` |
| `explorer.exe` | Runs from `C:\Windows`, never from a Temp folder |

Other red flags: a lookalike name such as `svch0st.exe`, a program in a Temp or AppData folder using a trusted name, a document reader holding an outside network connection.

## Reading UTC and time zones

* Windows records times in UTC, the world reference clock.
* A zone is written as plus or minus hours from UTC. Minus means behind UTC, plus means ahead.
* UTC to local: subtract for a minus zone. For example 22:00 UTC in a UTC minus 5 zone is 17:00 local.
* Local to UTC: add the same hours back.
* Find the computer's own zone with `printkey` on `ControlSet001\Control\TimeZoneInformation`.

## Safety and ethics

* Only analyse memory you are allowed to examine, such as lab samples and your own systems.
* Treat extracted malware as dangerous. Work in an isolated virtual machine.
* Do not publish real hashes, usernames or other sensitive details from real cases.

## Practising

I also built an interactive practice page for these commands, using made up sample output, so there is nothing real to leak. Public Windows XP memory samples are good for practice with the same commands.
