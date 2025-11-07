SWITCH_NAME       ?= rain-switch
BF_SDE            ?= /home/sde/bf-sde/bf-sde-9.13.3
BF_SDE_INSTALL    ?= $(BF_SDE)/install
P4_MAIN           ?= main

CMAKE             ?= cmake
BUILD_TYPE        ?= Release
CMAKE_ARGS        ?=
SUDO              ?= sudo -E
ROOT_PATH          := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD_PATH        := $(ROOT_PATH)/build
P4_PATH           := $(ROOT_PATH)/src/$(P4_MAIN).p4
P4_SOURCES        := $(wildcard $(ROOT_PATH)/src/*.p4)
CACHE_FILE        := $(BUILD_PATH)/CMakeCache.txt
STAMP_P4          := $(BUILD_PATH)/.p4.deps.stamp
LOG_FILES         := $(ROOT_PATH)/bf_drivers.log* $(ROOT_PATH)/zlog-cfg-cur*
CMAKE_COMMON_ARGS := -S "$(BF_SDE)/p4studio" \
                     -B "$(BUILD_PATH)" \
                     -DCMAKE_BUILD_TYPE="$(BUILD_TYPE)" \
                     -DCMAKE_INSTALL_PREFIX="$(BF_SDE_INSTALL)" \
                     -DCMAKE_MODULE_PATH="$(BF_SDE)/cmake" \
                     -DP4_NAME="$(SWITCH_NAME)" \
                     -DP4_PATH="$(P4_PATH)" \
                     -DSDE="$(BF_SDE)" \
                     $(CMAKE_ARGS)

.DEFAULT_GOAL := all
.PHONY: all configure build install run clean remake logclean distclean

all: build

$(BUILD_PATH):
	@mkdir -p "$@"
	@chmod 775 "$@"

configure: $(CACHE_FILE)

$(CACHE_FILE): | $(BUILD_PATH)
	$(CMAKE) $(CMAKE_COMMON_ARGS)

$(STAMP_P4): $(P4_SOURCES) | $(BUILD_PATH)
	@$(CMAKE) -E touch "$(P4_PATH)"
	@$(CMAKE) -E touch "$@"

build: $(STAMP_P4) configure
	$(CMAKE) --build "$(BUILD_PATH)" --target "$(SWITCH_NAME)"

#install: build
#	$(SUDO) $(CMAKE) --build "$(BUILD_PATH)" --target install

run: install
	SDE="$(BF_SDE)" SDE_INSTALL="$(BF_SDE_INSTALL)" \
	"$(BF_SDE)/run_switchd.sh" -p "$(SWITCH_NAME)"

clean:
	@{ [ -d "$(BUILD_PATH)" ] && $(CMAKE) --build "$(BUILD_PATH)" --target clean; } || true

remake: clean build

logclean:
	@$(RM) -f $(LOG_FILES)

distclean:
	@$(RM) -rf "$(BUILD_PATH)"
