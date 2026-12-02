
add_executable(powercfg_cmd powercfg.c powercfg.rc)
set_module_type(powercfg_cmd win32cui UNICODE)
target_link_libraries(powercfg_cmd conutils)
add_importlibs(powercfg_cmd powrprof advapi32 msvcrt kernel32)
set_target_properties(powercfg_cmd PROPERTIES OUTPUT_NAME "powercfg")
add_cd_file(TARGET powercfg_cmd DESTINATION reactos/system32 FOR all)
