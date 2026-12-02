
include_directories(${SHIMLIB_DIR})

spec2def(acgenral.dll genral.spec)

list(APPEND SOURCE
    addprocessparametersflags.c
    ignoredbgout.c
    ignorefreelib.c
    ignoreloadlibrary.c
    main.c
    shimtest.c
    themes.c
    genral.spec)

if(ARCH STREQUAL "amd64")
    list(APPEND SOURCE msys2.c)
endif()

add_library(acgenral MODULE
    ${SOURCE}
    genral.rc
    ${CMAKE_CURRENT_BINARY_DIR}/acgenral.def)

set_module_type(acgenral win32dll ENTRYPOINT DllMain 12)
target_link_libraries(acgenral shimlib)
add_delay_importlibs(acgenral uxtheme)
add_importlibs(acgenral kernel32 ntdll)
if(ARCH STREQUAL "i386")
    add_cd_file(TARGET acgenral DESTINATION reactos/AppPatch FOR all)
else()
    # As on Windows: 64-bit shims in AppPatch\AppPatch64, the 32-bit (WoW64) ones in AppPatch
    add_cd_file(TARGET acgenral DESTINATION reactos/AppPatch/AppPatch64 FOR all)
endif()
