
add_executable(mofcomp mofcomp.c)
set_module_type(mofcomp win32cui UNICODE)
add_importlibs(mofcomp ole32 msvcrt kernel32 ntdll)
add_cd_file(TARGET mofcomp DESTINATION reactos/system32/wbem FOR all)
