cmake_minimum_required(VERSION 3.16)
project(sshield C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
add_compile_options(-Wall -Wextra -Werror)

add_library(sshield_core STATIC
    src/findings.c
    src/sshkey.c
    src/sshd_config.c
    src/authkeys.c
    src/report.c)
target_include_directories(sshield_core PUBLIC src)

add_executable(sshield src/main.c)
target_link_libraries(sshield sshield_core)

enable_testing()
foreach(name sshkey sshd_config authkeys)
    add_executable(test_${name} tests/test_${name}.c)
    target_link_libraries(test_${name} sshield_core)
    add_test(NAME ${name} COMMAND test_${name})
endforeach()
