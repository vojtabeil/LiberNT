
add_definitions(
    -DWINE_REGISTER_DLL)

generate_idl_iids(wmiprxy.idl)
spec2def(wmiprxy.dll wmiprxy.spec)
add_rpcproxy_files(wmiprxy.idl)

list(APPEND SOURCE
    wmiprxy.rc
    ${CMAKE_CURRENT_BINARY_DIR}/wmiprxy_i.c
    ${CMAKE_CURRENT_BINARY_DIR}/wmiprxy_p.c
    ${CMAKE_CURRENT_BINARY_DIR}/proxy.dlldata.c
    ${CMAKE_CURRENT_BINARY_DIR}/wmiprxy.def)

set_source_files_properties(wmiprxy.rc PROPERTIES OBJECT_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wmiprxy.rgs)
add_library(wmiprxy MODULE ${SOURCE})
set_module_type(wmiprxy win32dll)
target_link_libraries(wmiprxy ${PSEH_LIB} wine)
add_importlibs(wmiprxy oleaut32 rpcrt4 msvcrt kernel32 ntdll)
add_cd_file(TARGET wmiprxy DESTINATION reactos/system32/wbem FOR all)
set_wine_module(wmiprxy)
