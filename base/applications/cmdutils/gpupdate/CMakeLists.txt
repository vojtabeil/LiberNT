
add_executable(gpupdate gpupdate.c gpupdate.rc)
set_module_type(gpupdate win32cui UNICODE)
target_link_libraries(gpupdate conutils)
add_importlibs(gpupdate advapi32 msvcrt kernel32)
add_cd_file(TARGET gpupdate DESTINATION reactos/system32 FOR all)
