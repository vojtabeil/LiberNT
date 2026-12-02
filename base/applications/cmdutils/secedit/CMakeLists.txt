
add_executable(secedit secedit.c inf.c secedit.rc)
set_module_type(secedit win32cui UNICODE)
target_link_libraries(secedit conutils)
add_importlibs(secedit samlib netapi32 advapi32 msvcrt kernel32 ntdll)
add_cd_file(TARGET secedit DESTINATION reactos/system32 FOR all)
