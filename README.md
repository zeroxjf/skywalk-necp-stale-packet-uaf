# Skywalk/NECP Stale Packet UAF

PoC for the macOS Skywalk/NECP stale-packet `data.kalloc` corruption.

Writeup: https://www.patreon.com/posts/i-chased-mythos-159626707

Panic reports and logs are in `evidence/`.

Build:

```sh
make
```

Run:

```sh
./run_skywalk_necp_stale_packet_uaf.sh smb://testuser:tester@127.0.0.1:1785/rumpus
```
