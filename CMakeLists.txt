# kerlico/nitrogen — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.22)
project(kerlico-nitrogen LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-nitrogen STATIC
  src/carrier_config.cpp
  src/carrier_config.hpp
  src/flow.cpp
  src/flow.hpp
  src/packet.hpp
  src/tcp_stream.cpp
  src/tcp_stream.hpp
  src/low_entropy.cpp
  src/carrier.cpp
  src/reliability.cpp
  src/candidate_registry.hpp
  src/slot_stream.hpp
  src/session.cpp
  src/module.cpp)
target_include_directories(kerlico-nitrogen PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-nitrogen
  PUBLIC kerlico-module
  PRIVATE kerlico-crypto)
kerlico_add_protocol(NAME nitrogen TARGET kerlico-nitrogen)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-nitrogen-server)
endif()

if(KERLICO_BUILD_TESTS)
  # Compile the launch hook into the test copy only.
  kerlico_add_test(nitrogen_carrier_and_session
    SOURCES tests/carrier_and_session.cpp src/session.cpp
    LIBS kerlico-nitrogen kerlico-crypto)
  target_compile_definitions(nitrogen_carrier_and_session PRIVATE KERLICO_NITROGEN_TEST_WORKER_START)
  kerlico_add_test(nitrogen_link_e2e
    SOURCES tests/link_e2e.cpp
    LIBS kerlico-nitrogen kerlico-server kerlico-ipstack kerlico-crypto)
  kerlico_add_test(nitrogen_reliability
    SOURCES tests/reliability.cpp
    LIBS kerlico-nitrogen kerlico-server kerlico-crypto)
  set_tests_properties(nitrogen_carrier_and_session nitrogen_link_e2e nitrogen_reliability
    PROPERTIES TIMEOUT 90)
endif()
