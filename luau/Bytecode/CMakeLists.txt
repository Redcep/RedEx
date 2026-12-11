target_sources(Luau.Bytecode PRIVATE
    include/Luau/BytecodeBuilder.h
    include/Luau/BytecodeCallInliner.h
    include/Luau/BytecodeDump.h
    include/Luau/BytecodeGraph.h
    include/Luau/BytecodeOps.h
    include/Luau/BytecodeValidation.h
    include/Luau/RobloxBytecodeEncoder.h
    include/Luau/Sccp.h

    src/BytecodeBuilder.cpp
    src/BytecodeCallInliner.cpp
    src/BytecodeDump.cpp
    src/BytecodeGraph.cpp
    src/BytecodeGraphParser.cpp
    src/BytecodeGraphParser.h
    src/BytecodeGraphValidator.cpp
    src/BytecodeGraphValidator.h
    src/BytecodeOps.cpp
    src/BytecodeValidation.cpp
    src/RobloxBytecodeEncoder.cpp
    src/Sccp.cpp
)
