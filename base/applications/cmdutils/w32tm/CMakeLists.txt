
add_executable(w32tm w32tm.c w32tm.rc)
set_module_type(w32tm win32cui UNICODE)
target_link_libraries(w32tm conutils)
add_importlibs(w32tm advapi32 msvcrt kernel32)
add_cd_file(TARGET w32tm DESTINATION reactos/system32 FOR all)
