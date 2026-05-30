# Local Device Panic Addendum

Date collected: 2026-05-30

## Source

- Copied panic: `panic_logs/panic-full-2026-05-30-032928.0002.panic`
- Source mtime: `2026-05-30 03:29:30 -0400`
- SHA-256: recorded in `source_sha256.txt`
- Extracted key lines: `panic_extract.txt`

## Device / Build

- Product: `Mac17,9`
- SoC: `T6050`
- OS: `macOS 26.5 (25F71)`
- Kernel: `Darwin Kernel Version 25.5.0 ... RELEASE_ARM64_T6050`

## Panic Signature

```text
panic(cpu 12 caller 0xfffffe005034e984): Kernel tag check fault
expected tagged address: 0xf3fffe32d81bfc00
pc: 0xfffffe004f9b0c2c
lr: 0x95b47e004f9438a8
far: 0xf5fffe32d81bfc00
esr: 0x0000000096000051
```

The panicked task was the submitted network PoC:

```text
pid 40703: skywalk_necp_stale_packet_uaf
```

The panic log also records `com.apple.filesystems.smbfs(6.0.1)` in the kernel-extension backtrace, matching the SMB-triggered path used by the PoC.

## Marker Correlation

The local tag fault captured the same payload words in registers that the VM allocator panic reported as modified freed-element contents:

```text
x8:  0x000e0000000004fa
x9:  0xc811000000010b00
x10: 0x000002100000001c
```

VM comparison:

```text
[data.kalloc.1024]: element modified after free (off:0, val:0x000e0000000004fa, sz:1024)
0:  0x000e0000000004fa
8:  0xc811000000010b00
16: 0x000002100000001c
```

## Assessment

This is the same stale-packet corruption primitive presenting differently on a newer local device/build.

On the VM, allocator validation reached the freed `data.kalloc.1024` element and reported the modified-after-free contents directly. On the local MIE-capable machine, the kernel hit a tag-check fault first while operating on a tagged pointer associated with the same corrupted packet/data state.

The strongest link is the identical controlled marker sequence:

```text
0x000e0000000004fa
0xc811000000010b00
0x000002100000001c
```

So this local panic should be documented as:

```text
Skywalk / NECP stale-packet corruption
local MIE manifestation: kernel tag check fault before allocator modified-after-free reporting
```

## Status

- Local panic collected: yes.
- Local panic copied into submission evidence: yes.
- Same PoC process: yes.
- Same SMB-triggered kernel path family: yes.
- Same controlled marker sequence as VM panic: yes.
