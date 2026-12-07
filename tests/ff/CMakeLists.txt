find_package(Boost REQUIRED COMPONENTS unit_test_framework)

# Pick your standard; adjust as needed.
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Collect test sources (one executable per file is nice for -R filtering)
file(GLOB FF_TEST_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp")


if (FF_TEST_SOURCES STREQUAL "")
    message(STATUS "No finite field tests found in ${CMAKE_CURRENT_SOURCE_DIR}")
endif()

foreach(TEST_SRC ${FF_TEST_SOURCES})
    get_filename_component(TEST_NAME ${TEST_SRC} NAME_WE)

    add_executable(${TEST_NAME} ${TEST_SRC})
    target_link_libraries(${TEST_NAME} Boost::unit_test_framework)
    target_compile_features(${TEST_NAME} PRIVATE cxx_std_20)

    target_include_directories(${TEST_NAME} PRIVATE ${PROJECT_SOURCE_DIR}/include)

    target_compile_definitions(${TEST_NAME}
      PRIVATE PROJECT_ROOT_DIR="${PROJECT_SOURCE_DIR}/../")

    link_binaries(${TEST_NAME})

    add_test(NAME ff.${TEST_NAME} COMMAND ${TEST_NAME})
endforeach()
