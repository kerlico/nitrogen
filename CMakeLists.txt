# kerlico/nitrogen — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.21)
project(kerlico-nitrogen LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_subdirectory(third_party/gmssl)

add_library(kerlico-nitrogen STATIC
  src/noise.cpp
  src/session.cpp
  src/ipsec.cpp
  src/gm_crypto.cpp
  src/module.cpp)
target_include_directories(kerlico-nitrogen PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-nitrogen
  PUBLIC kerlico-module
  PRIVATE kerlico-crypto nitrogen-gmssl)
kerlico_add_protocol(NAME nitrogen TARGET kerlico-nitrogen)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-nitrogen-server)
endif()

if(KERLICO_BUILD_TESTS)
  kerlico_add_test(nitrogen_noise_and_session
    SOURCES tests/noise_and_session.cpp
    LIBS kerlico-nitrogen kerlico-crypto)
  kerlico_add_test(nitrogen_ipsec
    SOURCES tests/ipsec.cpp
    LIBS kerlico-nitrogen kerlico-crypto nitrogen-gmssl)
  kerlico_add_test(nitrogen_link_e2e
    SOURCES tests/link_e2e.cpp
    LIBS kerlico-nitrogen kerlico-server kerlico-ipstack kerlico-crypto nitrogen-gmssl)
  set_tests_properties(nitrogen_noise_and_session nitrogen_ipsec nitrogen_link_e2e
    PROPERTIES TIMEOUT 90)
endif()
