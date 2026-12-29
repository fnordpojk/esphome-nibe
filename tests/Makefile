# Host tests for the component's platform-free parts: `make -C tests`.

CXX ?= g++
CXXFLAGS ?= -std=gnu++20 -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter
CPPFLAGS += -DNIBEGW_TGW_HOST_TEST
PYTHON ?= python3

COMPONENT := ../components/nibegw
SOURCES := main.cpp sha256.cpp $(wildcard test_*.cpp) \
	$(COMPONENT)/TgwProtocol.cpp $(COMPONENT)/TgwCrypto.cpp \
	$(COMPONENT)/TgwEngine.cpp $(COMPONENT)/TgwControl.cpp $(COMPONENT)/TgwFailsafe.cpp

.PHONY: test release clean
test: build/tests
	./build/tests

# Fails while there is any known defect.
release: build/tests
	./build/tests release

build/vectors.inc: vectors/thermaestro-gw.json gen_vectors.py
	@mkdir -p build
	$(PYTHON) gen_vectors.py $< $@

build/tests: $(SOURCES) $(wildcard *.h) $(wildcard $(COMPONENT)/Tgw*.h) $(COMPONENT)/NibeGwRequest.h build/vectors.inc
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ $(SOURCES)

clean:
	rm -rf build
