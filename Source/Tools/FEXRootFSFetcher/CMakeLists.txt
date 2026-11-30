add_executable(FEXRootFSFetcher Main.cpp)
list(APPEND LIBS FEXCore Common JemallocDummy ${PTHREAD_LIB})

LinkerGC(FEXRootFSFetcher)

install(TARGETS FEXRootFSFetcher RUNTIME
  DESTINATION bin
  COMPONENT Runtime)

# FEXRootFSFetcher drives Scripts/fastppcx86/rootfs/x86_sysroot.py for deterministic
# sha256 + OpenPGP verification, rootless extraction, and writable overlay bootstrap.
target_compile_definitions(FEXRootFSFetcher PRIVATE FEX_SOURCE_DIR="${PROJECT_SOURCE_DIR}")

install(DIRECTORY ${PROJECT_SOURCE_DIR}/Scripts/fastppcx86/rootfs/
  DESTINATION ${DATA_DIRECTORY}/rootfs
  COMPONENT Runtime
  FILES_MATCHING
    PATTERN "*.py"
    PATTERN "*.sh"
    PATTERN "*.manifest")

target_link_libraries(FEXRootFSFetcher PRIVATE ${LIBS})
