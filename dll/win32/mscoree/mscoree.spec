17 stub InitErrors
18 stub PostError
19 stub InitSSAutoEnterThread
20 stub UpdateError
22 stdcall LoadStringRC(long ptr long long)
23 stub ReOpenMetaDataWithMemory
24 stdcall -noname -arch=i386,x86_64 GetShimInterface(ptr ptr) mscoree_ordinal_24
24 stub -noname -arch=arm,arm64,riscv64,ppc GetShimInterface

@ stdcall -arch=i386,x86_64 CallFunctionShim() mscoree_fwd_CallFunctionShim
@ stub -arch=arm,arm64,riscv64,ppc CallFunctionShim
@ stdcall -arch=i386,x86_64 CloseCtrs() mscoree_fwd_CloseCtrs
@ stub -arch=arm,arm64,riscv64,ppc CloseCtrs
@ stdcall CLRCreateInstance(ptr ptr ptr)
@ stdcall ClrCreateManagedInstance(wstr ptr ptr)
@ stdcall CoEEShutDownCOM()
@ stdcall CoInitializeCor(long)
@ stdcall -arch=i386,x86_64 CoInitializeEE() mscoree_fwd_CoInitializeEE
@ stub -arch=arm,arm64,riscv64,ppc CoInitializeEE
@ stdcall -arch=i386,x86_64 CoUninitializeCor() mscoree_fwd_CoUninitializeCor
@ stub -arch=arm,arm64,riscv64,ppc CoUninitializeCor
@ stdcall -arch=i386,x86_64 CoUninitializeEE() mscoree_fwd_CoUninitializeEE
@ stub -arch=arm,arm64,riscv64,ppc CoUninitializeEE
@ stdcall -arch=i386,x86_64 CollectCtrs() mscoree_fwd_CollectCtrs
@ stub -arch=arm,arm64,riscv64,ppc CollectCtrs
@ stdcall CorBindToCurrentRuntime(wstr ptr ptr ptr)
@ stdcall -arch=i386,x86_64 CorBindToRuntime() mscoree_fwd_CorBindToRuntime
@ stub -arch=arm,arm64,riscv64,ppc CorBindToRuntime
@ stdcall -arch=i386,x86_64 CorBindToRuntimeByCfg() mscoree_fwd_CorBindToRuntimeByCfg
@ stub -arch=arm,arm64,riscv64,ppc CorBindToRuntimeByCfg
@ stdcall -arch=i386,x86_64 CorBindToRuntimeByPath() mscoree_fwd_CorBindToRuntimeByPath
@ stub -arch=arm,arm64,riscv64,ppc CorBindToRuntimeByPath
@ stdcall -arch=i386,x86_64 CorBindToRuntimeByPathEx() mscoree_fwd_CorBindToRuntimeByPathEx
@ stub -arch=arm,arm64,riscv64,ppc CorBindToRuntimeByPathEx
@ stdcall CorBindToRuntimeEx(wstr wstr long ptr ptr ptr)
@ stdcall CorBindToRuntimeHost(wstr wstr wstr ptr long ptr ptr ptr)
@ stdcall -arch=i386,x86_64 CorDllMainWorker() mscoree_fwd_CorDllMainWorker
@ stub -arch=arm,arm64,riscv64,ppc CorDllMainWorker
@ stdcall CorExitProcess(long)
@ stdcall CorGetSvc(ptr)
@ stdcall CorIsLatestSvc(ptr ptr)
@ stdcall -arch=i386,x86_64 CorMarkThreadInThreadPool() mscoree_fwd_CorMarkThreadInThreadPool
@ stub -arch=arm,arm64,riscv64,ppc CorMarkThreadInThreadPool
@ stdcall -arch=i386,x86_64 CorTickleSvc() mscoree_fwd_CorTickleSvc
@ stub -arch=arm,arm64,riscv64,ppc CorTickleSvc
@ stdcall CreateConfigStream(wstr ptr)
@ stdcall CreateDebuggingInterfaceFromVersion(long wstr ptr)
@ stdcall CreateInterface(ptr ptr ptr)
@ stdcall -private DllCanUnloadNow()
@ stdcall -private DllGetClassObject(ptr ptr ptr)
@ stdcall -private DllRegisterServer()
@ stdcall -private DllUnregisterServer()
@ stdcall -arch=i386,x86_64 EEDllGetClassObjectFromClass() mscoree_fwd_EEDllGetClassObjectFromClass
@ stub -arch=arm,arm64,riscv64,ppc EEDllGetClassObjectFromClass
@ stdcall -arch=i386,x86_64 EEDllRegisterServer() mscoree_fwd_EEDllRegisterServer
@ stub -arch=arm,arm64,riscv64,ppc EEDllRegisterServer
@ stdcall -arch=i386,x86_64 EEDllUnregisterServer() mscoree_fwd_EEDllUnregisterServer
@ stub -arch=arm,arm64,riscv64,ppc EEDllUnregisterServer
@ stdcall GetAssemblyMDImport(wstr ptr ptr)
@ stdcall -arch=i386,x86_64 GetCORRequiredVersion() mscoree_fwd_GetCORRequiredVersion
@ stub -arch=arm,arm64,riscv64,ppc GetCORRequiredVersion
@ stdcall -arch=i386,x86_64 GetCORRootDirectory() mscoree_fwd_GetCORRootDirectory
@ stub -arch=arm,arm64,riscv64,ppc GetCORRootDirectory
@ stdcall GetCORSystemDirectory(ptr long ptr)
@ stdcall GetCORVersion(ptr long ptr)
@ stdcall -arch=i386,x86_64 GetCompileInfo() mscoree_fwd_GetCompileInfo
@ stub -arch=arm,arm64,riscv64,ppc GetCompileInfo
@ stdcall GetFileVersion(wstr ptr long ptr)
@ stdcall -arch=i386,x86_64 GetHashFromAssemblyFile() mscoree_fwd_GetHashFromAssemblyFile
@ stub -arch=arm,arm64,riscv64,ppc GetHashFromAssemblyFile
@ stdcall -arch=i386,x86_64 GetHashFromAssemblyFileW() mscoree_fwd_GetHashFromAssemblyFileW
@ stub -arch=arm,arm64,riscv64,ppc GetHashFromAssemblyFileW
@ stdcall -arch=i386,x86_64 GetHashFromBlob() mscoree_fwd_GetHashFromBlob
@ stub -arch=arm,arm64,riscv64,ppc GetHashFromBlob
@ stdcall -arch=i386,x86_64 GetHashFromFile() mscoree_fwd_GetHashFromFile
@ stub -arch=arm,arm64,riscv64,ppc GetHashFromFile
@ stdcall -arch=i386,x86_64 GetHashFromFileW() mscoree_fwd_GetHashFromFileW
@ stub -arch=arm,arm64,riscv64,ppc GetHashFromFileW
@ stdcall -arch=i386,x86_64 GetHashFromHandle() mscoree_fwd_GetHashFromHandle
@ stub -arch=arm,arm64,riscv64,ppc GetHashFromHandle
@ stdcall -arch=i386,x86_64 GetHostConfigurationFile() mscoree_fwd_GetHostConfigurationFile
@ stub -arch=arm,arm64,riscv64,ppc GetHostConfigurationFile
@ stdcall -arch=i386,x86_64 GetMetaDataInternalInterface() mscoree_fwd_GetMetaDataInternalInterface
@ stub -arch=arm,arm64,riscv64,ppc GetMetaDataInternalInterface
@ stdcall -arch=i386,x86_64 GetMetaDataInternalInterfaceFromPublic() mscoree_fwd_GetMetaDataInternalInterfaceFromPublic
@ stub -arch=arm,arm64,riscv64,ppc GetMetaDataInternalInterfaceFromPublic
@ stdcall -arch=i386,x86_64 GetMetaDataPublicInterfaceFromInternal() mscoree_fwd_GetMetaDataPublicInterfaceFromInternal
@ stub -arch=arm,arm64,riscv64,ppc GetMetaDataPublicInterfaceFromInternal
@ stdcall -arch=i386,x86_64 GetPermissionRequests() mscoree_fwd_GetPermissionRequests
@ stub -arch=arm,arm64,riscv64,ppc GetPermissionRequests
@ stdcall -arch=i386,x86_64 GetPrivateContextsPerfCounters() mscoree_fwd_GetPrivateContextsPerfCounters
@ stub -arch=arm,arm64,riscv64,ppc GetPrivateContextsPerfCounters
@ stdcall -arch=i386,x86_64 GetProcessExecutableHeap() mscoree_fwd_GetProcessExecutableHeap
@ stub -arch=arm,arm64,riscv64,ppc GetProcessExecutableHeap
@ stdcall GetRealProcAddress(str ptr)
@ stdcall GetRequestedRuntimeInfo(wstr wstr wstr long long ptr long ptr ptr long ptr)
@ stdcall GetRequestedRuntimeVersion(wstr ptr long ptr)
@ stdcall -arch=i386,x86_64 GetRequestedRuntimeVersionForCLSID() mscoree_fwd_GetRequestedRuntimeVersionForCLSID
@ stub -arch=arm,arm64,riscv64,ppc GetRequestedRuntimeVersionForCLSID
@ stdcall -arch=i386,x86_64 GetStartupFlags() mscoree_fwd_GetStartupFlags
@ stub -arch=arm,arm64,riscv64,ppc GetStartupFlags
@ stdcall -arch=i386,x86_64 GetTargetForVTableEntry() mscoree_fwd_GetTargetForVTableEntry
@ stub -arch=arm,arm64,riscv64,ppc GetTargetForVTableEntry
@ stdcall GetTokenForVTableEntry(ptr ptr)
@ stdcall GetVersionFromProcess(ptr ptr long ptr)
@ stdcall -arch=i386,x86_64 GetXMLElement() mscoree_fwd_GetXMLElement
@ stub -arch=arm,arm64,riscv64,ppc GetXMLElement
@ stdcall -arch=i386,x86_64 GetXMLElementAttribute() mscoree_fwd_GetXMLElementAttribute
@ stub -arch=arm,arm64,riscv64,ppc GetXMLElementAttribute
@ stdcall -arch=i386,x86_64 GetXMLObject() mscoree_fwd_GetXMLObject
@ stub -arch=arm,arm64,riscv64,ppc GetXMLObject
@ stdcall LoadLibraryShim(wstr wstr ptr ptr)
@ stdcall -arch=i386,x86_64 LoadLibraryWithPolicyShim() mscoree_fwd_LoadLibraryWithPolicyShim
@ stub -arch=arm,arm64,riscv64,ppc LoadLibraryWithPolicyShim
@ stdcall LoadStringRCEx(long long ptr long long ptr)
@ stdcall LockClrVersion(ptr ptr ptr)
@ stdcall -arch=i386,x86_64 MetaDataGetDispenser() mscoree_fwd_MetaDataGetDispenser
@ stub -arch=arm,arm64,riscv64,ppc MetaDataGetDispenser
@ stdcall ND_CopyObjDst(ptr ptr long long)
@ stdcall ND_CopyObjSrc(ptr long ptr long)
@ stdcall ND_RI2(ptr long)
@ stdcall ND_RI4(ptr long)
@ stdcall -ret64 ND_RI8(ptr long)
@ stdcall ND_RU1(ptr long)
@ stdcall ND_WI2(ptr long long)
@ stdcall ND_WI4(ptr long long)
@ stdcall ND_WI8(ptr long int64)
@ stdcall ND_WU1(ptr long long)
@ stdcall -arch=i386,x86_64 OpenCtrs() mscoree_fwd_OpenCtrs
@ stub -arch=arm,arm64,riscv64,ppc OpenCtrs
@ stdcall -arch=i386,x86_64 ReOpenMetaDataWithMemoryEx() mscoree_fwd_ReOpenMetaDataWithMemoryEx
@ stub -arch=arm,arm64,riscv64,ppc ReOpenMetaDataWithMemoryEx
@ stub RunDll@ShimW
@ stdcall -arch=i386,x86_64 RuntimeOSHandle() mscoree_fwd_RuntimeOSHandle
@ stub -arch=arm,arm64,riscv64,ppc RuntimeOSHandle
@ stdcall -arch=i386,x86_64 RuntimeOpenImage() mscoree_fwd_RuntimeOpenImage
@ stub -arch=arm,arm64,riscv64,ppc RuntimeOpenImage
@ stdcall -arch=i386,x86_64 RuntimeReleaseHandle() mscoree_fwd_RuntimeReleaseHandle
@ stub -arch=arm,arm64,riscv64,ppc RuntimeReleaseHandle
@ stdcall -arch=i386,x86_64 SetTargetForVTableEntry() mscoree_fwd_SetTargetForVTableEntry
@ stub -arch=arm,arm64,riscv64,ppc SetTargetForVTableEntry
@ stdcall -arch=i386,x86_64 StrongNameCompareAssemblies() mscoree_fwd_StrongNameCompareAssemblies
@ stub -arch=arm,arm64,riscv64,ppc StrongNameCompareAssemblies
@ stdcall -arch=i386,x86_64 StrongNameErrorInfo() mscoree_fwd_StrongNameErrorInfo
@ stub -arch=arm,arm64,riscv64,ppc StrongNameErrorInfo
@ stdcall -arch=i386,x86_64 StrongNameFreeBuffer() mscoree_fwd_StrongNameFreeBuffer
@ stub -arch=arm,arm64,riscv64,ppc StrongNameFreeBuffer
@ stdcall -arch=i386,x86_64 StrongNameGetBlob() mscoree_fwd_StrongNameGetBlob
@ stub -arch=arm,arm64,riscv64,ppc StrongNameGetBlob
@ stdcall -arch=i386,x86_64 StrongNameGetBlobFromImage() mscoree_fwd_StrongNameGetBlobFromImage
@ stub -arch=arm,arm64,riscv64,ppc StrongNameGetBlobFromImage
@ stdcall -arch=i386,x86_64 StrongNameGetPublicKey() mscoree_fwd_StrongNameGetPublicKey
@ stub -arch=arm,arm64,riscv64,ppc StrongNameGetPublicKey
@ stdcall -arch=i386,x86_64 StrongNameHashSize() mscoree_fwd_StrongNameHashSize
@ stub -arch=arm,arm64,riscv64,ppc StrongNameHashSize
@ stdcall -arch=i386,x86_64 StrongNameKeyDelete() mscoree_fwd_StrongNameKeyDelete
@ stub -arch=arm,arm64,riscv64,ppc StrongNameKeyDelete
@ stdcall -arch=i386,x86_64 StrongNameKeyGen() mscoree_fwd_StrongNameKeyGen
@ stub -arch=arm,arm64,riscv64,ppc StrongNameKeyGen
@ stdcall -arch=i386,x86_64 StrongNameKeyGenEx() mscoree_fwd_StrongNameKeyGenEx
@ stub -arch=arm,arm64,riscv64,ppc StrongNameKeyGenEx
@ stdcall -arch=i386,x86_64 StrongNameKeyInstall() mscoree_fwd_StrongNameKeyInstall
@ stub -arch=arm,arm64,riscv64,ppc StrongNameKeyInstall
@ stdcall -arch=i386,x86_64 StrongNameSignatureGeneration() mscoree_fwd_StrongNameSignatureGeneration
@ stub -arch=arm,arm64,riscv64,ppc StrongNameSignatureGeneration
@ stdcall -arch=i386,x86_64 StrongNameSignatureGenerationEx() mscoree_fwd_StrongNameSignatureGenerationEx
@ stub -arch=arm,arm64,riscv64,ppc StrongNameSignatureGenerationEx
@ stdcall -arch=i386,x86_64 StrongNameSignatureSize() mscoree_fwd_StrongNameSignatureSize
@ stub -arch=arm,arm64,riscv64,ppc StrongNameSignatureSize
@ stdcall StrongNameSignatureVerification(wstr long ptr)
@ stdcall StrongNameSignatureVerificationEx(wstr long ptr)
@ stdcall -arch=i386,x86_64 StrongNameSignatureVerificationFromImage() mscoree_fwd_StrongNameSignatureVerificationFromImage
@ stub -arch=arm,arm64,riscv64,ppc StrongNameSignatureVerificationFromImage
@ stdcall StrongNameTokenFromAssembly(wstr ptr ptr)
@ stdcall -arch=i386,x86_64 StrongNameTokenFromAssemblyEx() mscoree_fwd_StrongNameTokenFromAssemblyEx
@ stub -arch=arm,arm64,riscv64,ppc StrongNameTokenFromAssemblyEx
@ stdcall -arch=i386,x86_64 StrongNameTokenFromPublicKey() mscoree_fwd_StrongNameTokenFromPublicKey
@ stub -arch=arm,arm64,riscv64,ppc StrongNameTokenFromPublicKey
@ stdcall -arch=i386,x86_64 TranslateSecurityAttributes() mscoree_fwd_TranslateSecurityAttributes
@ stub -arch=arm,arm64,riscv64,ppc TranslateSecurityAttributes
@ stdcall _CorDllMain(long long ptr)
@ stdcall _CorExeMain2(ptr long ptr ptr ptr)
@ stdcall _CorExeMain()
@ stdcall _CorImageUnloading(ptr)
@ stdcall _CorValidateImage(ptr wstr)
