# clpcdump

READ-ONLY diagnostic for the iOS 15.1.1 AppleCLPC "P-cores stuck at 2016 MHz" bug on iPhone14,3 (A15, D64AP, build 19B81), roothide Dopamine.

    sudo clpcdump                 # one snapshot (text)
    sudo clpcdump --raw           # + raw hexdumps of the CLPC global / per-cpu object
    sudo clpcdump --json
    sudo clpcdump --watch 10      # every 10 s, also appended to /var/mobile/clpcdump.log
    clpcdump --no-kernel          # IOReport + sysctl only

Kernel offsets come from static analysis of the 19B81 kernelcache only (see header of main.c).
The tool refuses to read the kernel unless the build is 19B81 on iPhone14,3 and three kernel signatures match (override: --force).
It resolves only libjailbreak's read functions and never writes kernel memory.
