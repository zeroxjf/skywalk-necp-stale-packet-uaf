CC ?= clang
CFLAGS ?= -Wall -Wextra -O2
BUILD_DIR := build

.PHONY: all clean

all: $(BUILD_DIR)/skywalk_necp_stale_packet_uaf $(BUILD_DIR)/aio_reclaim_pressure

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/skywalk_necp_stale_packet_uaf: skywalk_necp_stale_packet_uaf.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -o $@ $<

$(BUILD_DIR)/aio_reclaim_pressure: aio_reclaim_pressure.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BUILD_DIR)
