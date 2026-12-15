cmake_minimum_required(VERSION 3.20)
project(test_ebpf C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON) # clangd uchun

find_program(CLANG_EXE   clang   REQUIRED)
find_program(BPFTOOL_EXE bpftool REQUIRED)

# ---------------------------------------------------------------------------
# 1. vmlinux.h — joriy kernelning barcha turlari (task_struct va h.k.)
#    Har bir kompyuterda o'z kerneli uchun build vaqtida yaratiladi.
# ---------------------------------------------------------------------------
set(VMLINUX_H ${CMAKE_BINARY_DIR}/vmlinux.h)
add_custom_command(
    OUTPUT  ${VMLINUX_H}
    COMMAND ${BPFTOOL_EXE} btf dump file /sys/kernel/btf/vmlinux format c > ${VMLINUX_H}
    COMMENT "Generating vmlinux.h"
)

# ---------------------------------------------------------------------------
# 2. Kernel qismi: har bir bpf/<nom>.bpf.c -> build/<nom>.bpf.o
#    Yangi modul qo'shsangiz: nomini shu ro'yxatga va src/loader.c ga yozing.
# ---------------------------------------------------------------------------
set(BPF_MODULES process thread file)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64")
    set(BPF_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64")
    set(BPF_ARCH arm64)
endif()

set(BPF_OBJECTS "")
foreach(mod ${BPF_MODULES})
    set(src ${CMAKE_SOURCE_DIR}/bpf/${mod}.bpf.c)
    set(obj ${CMAKE_BINARY_DIR}/${mod}.bpf.o)
    add_custom_command(
        OUTPUT  ${obj}
        COMMAND ${CLANG_EXE} -O2 -g -target bpf -D__TARGET_ARCH_${BPF_ARCH} -Wno-missing-declarations
                -I${CMAKE_BINARY_DIR}            # vmlinux.h
                -I${CMAKE_SOURCE_DIR}/include    # events.h
                -I${CMAKE_SOURCE_DIR}/bpf        # common.bpf.h
                -c ${src} -o ${obj}
        DEPENDS ${src} ${VMLINUX_H}
                ${CMAKE_SOURCE_DIR}/bpf/common.bpf.h
                ${CMAKE_SOURCE_DIR}/include/events.h
        COMMENT "Building eBPF module: ${mod}.bpf.o"
    )
    list(APPEND BPF_OBJECTS ${obj})
endforeach()

add_custom_target(bpf_modules ALL DEPENDS ${BPF_OBJECTS})

# ---------------------------------------------------------------------------
# 3. User-space qismi: tracer dasturi
#    .bpf.o fayllar ham build/ papkada, ya'ni dastur yonida turadi.
# ---------------------------------------------------------------------------
add_executable(tracer
    src/main.c
    src/loader.c
    src/dispatcher.c
    src/handlers/print.c
    src/handlers/process.c
    src/handlers/thread.c
    src/handlers/file.c
)
target_include_directories(tracer PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_options(tracer PRIVATE -Wall -Wextra)
target_link_libraries(tracer PRIVATE bpf)
add_dependencies(tracer bpf_modules)
