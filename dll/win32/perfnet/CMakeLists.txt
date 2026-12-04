
spec2def(perfnet.dll perfnet.spec)

add_library(perfnet MODULE
    perfnet.c
    ${CMAKE_CURRENT_BINARY_DIR}/perfnet.def)

set_module_type(perfnet win32dll)
add_importlibs(perfnet iphlpapi msvcrt kernel32 ntdll)
add_cd_file(TARGET perfnet DESTINATION reactos/system32 FOR all)
