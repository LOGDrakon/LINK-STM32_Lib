cmake_minimum_required(VERSION 3.16)
project(link_device C)

# Bibliothèque LINK (portable). Sur STM32 (CubeIDE / CMake STM32CubeMX), ajoutez
# simplement link/src/*.c, link/crypto/*.c et ports/stm32/*.c à votre projet.

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(LINK_BUILD_HOST "Construire le simulateur hôte et les tests" ON)

add_library(link STATIC
    link/src/link_core.c
    link/src/link_util.c
    link/crypto/link_crypto_common.c
    link/crypto/link_crypto_mbedtls.c)
target_include_directories(link PUBLIC link/include)
target_compile_options(link PRIVATE -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion)

if(LINK_BUILD_HOST)
    find_library(MBEDCRYPTO_LIB mbedcrypto REQUIRED)
    find_path(MBEDTLS_INCLUDE mbedtls/ecdsa.h REQUIRED)
    target_include_directories(link PUBLIC ${MBEDTLS_INCLUDE})
    target_link_libraries(link PUBLIC ${MBEDCRYPTO_LIB})

    add_library(link_port_posix STATIC ports/posix/link_port_posix.c)
    target_include_directories(link_port_posix PUBLIC ports/posix)
    target_link_libraries(link_port_posix PUBLIC link)

    add_executable(link_host_device examples/host_device/main.c)
    target_link_libraries(link_host_device link_port_posix link)

    enable_testing()
    add_executable(link_tests tests/test_link.c)
    target_link_libraries(link_tests link_port_posix link)
    add_test(NAME link_tests COMMAND link_tests)
endif()

if(LINK_BUILD_HOST)
    # Vérification de compilation des ports STM32 contre des stubs HAL (pas d'exécution).
    add_library(link_stm32_check OBJECT
        ports/stm32/link_port_stm32.c
        ports/stm32/link_stm32_uart.c
        ports/stm32/link_stm32_usb_cdc.c
        ports/stm32/link_esp_at.c
        ports/stm32/link_stm32wb_ble.c
        examples/stm32_nucleo/link_app.c)
    target_include_directories(link_stm32_check PRIVATE
        tests/stm32_stubs examples/stm32_nucleo ports/stm32 link/include)
    target_compile_definitions(link_stm32_check PRIVATE
        LINK_USER_CONFIG LINK_APP_USE_USB=1 LINK_APP_USE_WIFI=1 LINK_APP_USE_BLE=1)
    target_compile_options(link_stm32_check PRIVATE -Wall -Wextra)
endif()
