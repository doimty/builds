# clpcdump changes

## 0.1.0 (2026-12-25)
- First version. READ-ONLY dump of AppleT8110CLPC state on iPhone14,3 / iOS 15.1.1 (19B81):
  kslide, kernel signature check (Mach-O magic + two code signatures), G+0x2c flags, floor table G+0x1778,
  per-cpu cluster map (G+0xbf8) and current state (OBJ+cpu*0x100+0x75, OBJ = G+0x2400),
  per-cluster core bitmap (G+0xc40+cl*0x90), refcount table (OBJ+cl*0x100+0x600) checked against cpu states,
  timestamps (+0x610), optional raw hexdumps (--raw, --objdump).
- IOReport "CPU Stats" core/complex performance-state residency over 1 s, pmgr DVFS tables, hw.perflevel* sysctls.
- --json, --watch N (appends to /var/mobile/clpcdump.log), --no-kernel, --force.
- Kernel reads go through roothide Dopamine libjailbreak kreadbuf (dlopen, read symbols only), with address-window checks.
