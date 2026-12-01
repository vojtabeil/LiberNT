
add_library(comres MODULE comres.rc)
set_module_type(comres win32dll ENTRYPOINT 0 UNICODE)
add_dependencies(comres psdk)
add_cd_file(TARGET comres DESTINATION reactos/system32 FOR all)
