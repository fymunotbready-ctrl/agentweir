CXX ?= g++
# The version printed by `agentweir version`. Release builds pass the tag:
#   make VERSION=0.4.0
# A release whose binary reports a different version than its tag is a lie, so
# the release workflow fails the build when the two disagree.
VERSION ?= 0.4.0
DEFS = -DAGENTWEIR_VERSION=\"$(VERSION)\"
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -Wpedantic -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE $(DEFS)
LDFLAGS = -pthread
ifeq ($(shell uname),Linux)
LDFLAGS += -pie -Wl,-z,relro,-z,now
endif

# make STATIC=1 links the C++ runtime statically (used for the Docker image and release builds, Linux only).
ifeq ($(shell uname),Linux)
ifdef STATIC
LDFLAGS += -static-libstdc++ -static-libgcc
endif
endif

agentweir: src/main.cpp src/*.hpp
	$(CXX) $(CXXFLAGS) src/main.cpp -o agentweir $(LDFLAGS)

# Build with memory-error and undefined-behaviour detectors (used by the tests).
asan: src/main.cpp src/*.hpp
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer \
	  $(DEFS) src/main.cpp -o agentweir-asan -pthread

# Build with the thread detector (used for the concurrent stress test).
tsan: src/main.cpp src/*.hpp
	$(CXX) -std=c++17 -O1 -g -Wall -Wextra -fsanitize=thread -fno-omit-frame-pointer \
	  $(DEFS) src/main.cpp -o agentweir-tsan -pthread

test: asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_agentweir.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_log.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_phase2.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_phase3.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_landlock.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_m2.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_evidence.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_policy_bundle.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_licence.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_init_templates.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_gate.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_timeline.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_fleet.py ./agentweir-asan
# Seatbelt confinement only exists on macOS; the script prints SKIP on Linux.
# CI runs it in its own step and passes MACOS_CONFINE=0 to avoid a second run.
ifeq ($(shell uname),Darwin)
ifneq ($(MACOS_CONFINE),0)
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_macos_confine.py ./agentweir-asan
endif
endif

# Malformed-input and tamper tests: policy parser, redaction, audit chain, proxy.
fuzz: asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_fuzz_policy.py ./agentweir-asan
	ASAN_OPTIONS=detect_leaks=0 python3 tests/test_fuzz_surface.py ./agentweir-asan

# Phase 3's confined path under the thread detector. Skips itself (exit 0) on
# kernels that refuse user namespaces, printing the kernel's reason.
confine-tsan: tsan
	TSAN_OPTIONS=report_signal_unsafe=0 python3 tests/test_phase3.py ./agentweir-tsan

# 300 concurrent connections through the proxy, under both detectors.
stress: asan tsan
	ASAN_OPTIONS=detect_leaks=0 TSAN_OPTIONS=report_signal_unsafe=0 python3 tests/stress.py ./agentweir-asan
	TSAN_OPTIONS=report_signal_unsafe=0 python3 tests/stress.py ./agentweir-tsan

clean:
	rm -f agentweir agentweir-asan agentweir-tsan
