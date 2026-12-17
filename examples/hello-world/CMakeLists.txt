cmake_minimum_required(VERSION 3.20.0)

# Use the module from this checkout directly; no second clone/copy is needed.
list(APPEND ZEPHYR_EXTRA_MODULES "${CMAKE_CURRENT_LIST_DIR}/../..")
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zephyr_sbom_hello_world VERSION 1.0.0)

target_sources(app PRIVATE src/main.c)
