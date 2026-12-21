cmake_minimum_required(VERSION 3.20.0)

# Use this checkout and two independently discoverable local example modules.
list(APPEND ZEPHYR_EXTRA_MODULES
    "${CMAKE_CURRENT_LIST_DIR}/../.."
    "${CMAKE_CURRENT_LIST_DIR}/modules/header-used"
    "${CMAKE_CURRENT_LIST_DIR}/modules/header-unused")
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zephyr_sbom_header_only VERSION 1.0.0)
target_sources(app PRIVATE src/main.c)
