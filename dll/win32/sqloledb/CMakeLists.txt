
spec2def(sqloledb.dll sqloledb.spec)

list(APPEND SOURCE
    sqloledb.c
    ${CMAKE_CURRENT_BINARY_DIR}/sqloledb.def)

add_library(sqloledb MODULE ${SOURCE})
set_module_type(sqloledb win32dll UNICODE)
target_link_libraries(sqloledb uuid wine)
add_importlibs(sqloledb ole32 advapi32 msvcrt kernel32 ntdll)
add_cd_file(TARGET sqloledb DESTINATION reactos/system32 FOR all)
