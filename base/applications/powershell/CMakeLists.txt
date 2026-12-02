
add_executable(powershell powershell.c powershell.rc)
set_module_type(powershell win32cui UNICODE)
add_importlibs(powershell advapi32 msvcrt kernel32)
add_cd_file(TARGET powershell DESTINATION reactos/system32/WindowsPowerShell/v1.0 FOR all)
