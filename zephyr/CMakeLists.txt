# Opt-in target. In a regular Zephyr application this target is added only
# when explicitly requested. It never runs as part of the firmware build.
if(CONFIG_ZEPHYR_SBOM)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  set(_sbom_module_root "${CMAKE_CURRENT_LIST_DIR}/..")
  add_custom_target(sbom
    COMMAND ${Python3_EXECUTABLE} "${_sbom_module_root}/scripts/west_sbom.py"
            "${APPLICATION_BINARY_DIR}"
    WORKING_DIRECTORY "${APPLICATION_SOURCE_DIR}"
    COMMENT "Generating Zephyr CycloneDX SBOM"
    VERBATIM)
endif()
