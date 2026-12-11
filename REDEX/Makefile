# RedEx / RedShed Lua bytecode loader (split build)
ROOT ?= ..

CXX      = g++
# -Wl,--no-undefined makes the link fail if any symbol the loader needs is
# missing -- the split into loader/*.cpp makes it far too easy to drop a
# definition by accident (a shared library would otherwise link happily with
# an undefined symbol and only crash at dlopen() time).
CXXFLAGS = -shared -fPIC -O2 -Wall -Wextra -std=c++17 \
           -Wl,--no-undefined -Wl,--allow-shlib-undefined
INCLUDES = -I$(ROOT)/luau/Compiler/include \
           -I$(ROOT)/luau/VM/include \
           -I$(ROOT)/luau/Common/include \
           -I$(ROOT)/luau/Bytecode/include \
           -I$(ROOT)/luau/Ast/include \
           -I.
LIBDIR   = $(ROOT)/build_pic
TARGET   = libbytecode_loader.so

LOADER_SRCS = loader/log.cpp \
              loader/maps.cpp \
              loader/opmap.cpp \
              loader/patch.cpp \
              loader/fault.cpp \
              loader/sec.cpp \
              loader/tag.cpp \
              loader/config.cpp \
              loader/fileio.cpp \
              loader/exbeta.cpp \
              loader/exbeta_lua.cpp \
              loader/rpc.cpp \
              loader/loadstring.cpp \
              loader/preamble.cpp \
              loader/load.cpp
ENTRY    = redex_entry.cpp
LIBS     = $(LIBDIR)/libLuau.Compiler.a \
           $(LIBDIR)/libLuau.Bytecode.a \
           $(LIBDIR)/libLuau.VM.a \
           $(LIBDIR)/libLuau.Ast.a \
           $(LIBDIR)/libLuau.Common.a

all: $(TARGET)

$(TARGET): $(LOADER_SRCS) $(ENTRY)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $(TARGET) $(LOADER_SRCS) $(LIBS) $(ENTRY)

clean:
	rm -f $(TARGET)

.PHONY: all clean
