# M4 Mac Mini Default-Path Panic Report

Date collected: 2026-05-30

## Device / Build

- Host: `jf-minis-mini.lan`
- Product: `Mac16,10`
- SoC: `8132`
- OS: `macOS 26.5 (25F71)`
- Kernel: `Darwin Kernel Version 25.5.0 ... RELEASE_ARM64_T8132`

## Dependency Fix

The Mini had Homebrew at `/opt/homebrew/bin/brew`, but `brew install pycryptodome` did not install a formula. The server-side dependency was installed into a staged Homebrew-Python venv instead:

```text
/Users/jf-mac-mini/submission_poc_test/pycrypto-venv
pycryptodome-3.23.0
crypto=ok
```

## Mismatched Run

The first crypto-enabled loopback run used a Mini-specific URL/principal:

```text
smb://jf-mac-mini:tester@127.0.0.1:1785/rumpus
jf-mac-mini@SKYNECP.LOCAL
```

That did reach the fake SMB server and the direct IOCTL path, but it did not panic:

```text
direct-ioctl ret_out=1024
direct-ioctl ret_out=1152
delayed-necp-post-action action=add-flow rc=-1 errno=22
fresh_reports=0
```

This was not equivalent to the local M5 run shape because the PoC script still hardcodes the manual auth fields as `testuser/tester/SKYNECP`.

## Correct Default-Path Run

The Mini was rerun with the default/no-argument script invocation, matching the submitted local run shape:

```text
cd /Users/jf-mac-mini/submission_poc_test/skywalk_necp_stale_packet_uaf
PATH=/Users/jf-mac-mini/submission_poc_test/pycrypto-venv/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
SKYNECP_SERVER_LOG=/tmp/packet_loopback_default_exact_server.log
SKYNECP_POC_BIN=/Users/jf-mac-mini/submission_poc_test/build/skywalk_necp_stale_packet_uaf
./run_skywalk_necp_stale_packet_uaf.sh
```

The client reached the expected SMB path:

```text
url=smb://testuser:tester@127.0.0.1:1785/rumpus
client_principal_len=22 value=testuser@SKYNECP.LOCAL
manual ioctl rc=-1 errno=80
low-tree-connect rc=0
low-create rc=0 ntstatus=0x00000000
direct-ioctl iter=1 ret_out=1024
direct-ioctl iter=2 ret_out=1152
```

The Mini then panicked and produced one fresh panic report:

```text
panic_logs/packet_loopback_default_exact/panic-full-2026-05-30-035327.0002.panic
sha256 acb817c8b73804357cbe675d1cc00392d04e0e2a9b87608c874180218835480e
```

## Panic Signature

```text
panic(cpu 6 caller 0xfffffe00449348cc): [data.kalloc.1024]: element modified after free (off:0, val:0x000e0000000004fa, sz:1024, ptr:0xfffffe2fb264ac00)
    0: 0x000e0000000004fa
    8: 0xc811000000010b00
   16: 0x000002100000001c
   48: 0x0002100000001cc9
   56: 0x0000000100007f50
```

The panicked task was the submitted network PoC:

```text
pid 78332: skywalk_necp_stale_packet_uaf
```

## Assessment

The M4 Mini does reproduce the stale-packet corruption. The earlier non-panic result was a bad comparison run caused by changing the SMB URL/principal away from the default `testuser` path while the script still used `testuser` in the manual auth ioctl.

The trusted comparison is:

- M4 Mini / T8132 / non-MIE: `data.kalloc.1024` modified-after-free with controlled marker at offset 0.
- M5 Pro / T6050 / MIE: kernel tag-check fault with the same marker sequence in registers.

Post-run cleanup found no remaining local or remote listener/helper processes.
