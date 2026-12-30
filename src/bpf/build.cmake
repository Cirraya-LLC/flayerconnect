option(FLAYER_BPF "Build optional private Linux kernel instrumentation when available" ON)
if(FLAYER_BPF AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    pkg_check_modules(LIBBPF IMPORTED_TARGET libbpf>=1.1)
    find_program(BPF_CLANG NAMES clang-23 clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14 clang)
    if(BPF_CLANG)
        execute_process(COMMAND "${BPF_CLANG}" -print-targets OUTPUT_VARIABLE bpf_targets ERROR_QUIET)
    endif()
    if(TARGET PkgConfig::LIBBPF AND bpf_targets MATCHES "bpf")
        set(FLAYER_HAVE_BPF ON)
        target_compile_definitions(flayer PRIVATE FLAYER_HAVE_BPF=1)
        target_link_libraries(flayer PRIVATE PkgConfig::LIBBPF)
        target_include_directories(flayer PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
        set(bpf_dir "${CMAKE_CURRENT_LIST_DIR}")
        file(RELATIVE_PATH bpf_sources "${CMAKE_CURRENT_SOURCE_DIR}" "${bpf_dir}")
        set(bpf_includes "-I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
        foreach(dir IN LISTS LIBBPF_INCLUDE_DIRS)
            list(APPEND bpf_includes "-I${dir}")
        endforeach()
        foreach(name IN ITEMS observe relay)
            set(elf "${CMAKE_CURRENT_BINARY_DIR}/${name}.bpf.o")
            set(header "${CMAKE_CURRENT_BINARY_DIR}/${name}.bpf.inc")
            # The ELF is embedded verbatim. Keep BTF and source locations for
            # diagnostics without embedding the builder's checkout or work path.
            add_custom_command(OUTPUT "${header}" BYPRODUCTS "${elf}"
                COMMAND "${BPF_CLANG}" -target bpf -O2 -g -fdebug-compilation-dir=.
                    -Wall -Werror ${bpf_includes} -c "${bpf_sources}/${name}.bpf.c" -o "${elf}"
                COMMAND "${CMAKE_COMMAND}" "-DINPUT=${elf}" "-DOUTPUT=${header}" "-DNAME=${name}"
                    -P "${bpf_dir}/embed.cmake"
                DEPENDS "${bpf_dir}/${name}.bpf.c" "${bpf_dir}/observations.h" "${bpf_dir}/relay.h" "${bpf_dir}/embed.cmake"
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                VERBATIM)
            target_sources(flayer PRIVATE "${header}")
        endforeach()
    else()
        message(STATUS "Building with portable socket support. Optional kernel features require libbpf and a BPF-capable clang.")
    endif()
endif()
