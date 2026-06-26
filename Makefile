CC = g++
CFLAGS = -Wall -O2
LDFLAGS = -liphlpapi -lws2_32
TARGET = monitor

all: $(TARGET)

$(TARGET): main.cpp geoip_lookup.cpp geoip_lookup.h | geoip.bin
	$(CC) $(CFLAGS) main.cpp geoip_lookup.cpp -o $(TARGET).exe $(LDFLAGS)

# Auto-generate geoip.bin from geoip.dat (requires Go)
geoip.bin:
	@if [ -f geoip.dat ]; then \
		go run convert_geoip.go geoip.dat geoip.bin; \
	else \
		echo "geoip.dat not found, skipping geoip.bin (run 'make geoip' after placing geoip.dat)"; \
	fi

geoip: geoip.bin

clean:
	rm -f $(TARGET).exe geoip.bin
