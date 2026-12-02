
spec2def(authfwcfg.dll authfwcfg.spec)

list(APPEND SOURCE
    authfwcfg.c
    authfwcfg.rc
    ${CMAKE_CURRENT_BINARY_DIR}/authfwcfg.def)

add_library(authfwcfg MODULE ${SOURCE})
set_module_type(authfwcfg win32dll UNICODE)
add_importlibs(authfwcfg netsh ole32 shlwapi user32 advapi32 msvcrt kernel32 ntdll)
add_cd_file(TARGET authfwcfg DESTINATION reactos/system32 FOR all)
