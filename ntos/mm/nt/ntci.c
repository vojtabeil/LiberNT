/*
 * PROJECT:     LiberNT NT Virtual Memory Subsystem
 * FILE:        ntoskrnl/nvs/nt/ntci.c
 * PURPOSE:     Process image signing policy at image section creation
 *
 * SPDX-FileCopyrightText: 2026 Ahmed ARIF
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <mm/nt/mint.h>
#include <libernt/ci.h>
#include "catalog.h"

#define TAG_CODE_INTEGRITY 'gImM'
#define MI_CI_CHUNK (64 * 1024)

typedef struct _MI_CI_FILE
{
    PFILE_OBJECT File;
    PUCHAR Bounce;
    NTSTATUS Status;
} MI_CI_FILE, *PMI_CI_FILE;

void *
CiAllocate(size_t Count, size_t Size)
{
    PVOID Buffer;

    if (!Count || !Size || Count > (SIZE_T)-1 / Size)
        return NULL;

    Buffer = ExAllocatePoolWithTag(PagedPool, Count * Size, TAG_CODE_INTEGRITY);
    if (Buffer)
        RtlZeroMemory(Buffer, Count * Size);

    return Buffer;
}

void
CiFree(void *Allocation)
{
    if (Allocation)
        ExFreePoolWithTag(Allocation, TAG_CODE_INTEGRITY);
}

static int
MiCiReadFile(void *Context, uint64_t Offset, void *Buffer, size_t Length)
{
    PMI_CI_FILE File = Context;
    PUCHAR Output = Buffer;

    if (Length > MAXULONG - 2 * PAGE_SIZE || Offset > MAXLONGLONG - Length)
    {
        File->Status = STATUS_INVALID_PARAMETER;
        return 0;
    }

    while (Length != 0)
    {
        ULONG Adjustment = (ULONG)(Offset & (PAGE_SIZE - 1));
        ULONG Chunk = (ULONG)min(Length, (size_t)(MI_CI_CHUNK - Adjustment));
        ULONG Transferred;

        File->Status = MiPagingIo(File->File, Offset - Adjustment, ROUND_TO_PAGES(Chunk + Adjustment), File->Bounce,
                                  FALSE, &Transferred);
        if (!NT_SUCCESS(File->Status))
            return 0;

        if (Transferred < Chunk + Adjustment)
        {
            File->Status = STATUS_END_OF_FILE;
            return 0;
        }

        RtlCopyMemory(Output, File->Bounce + Adjustment, Chunk);
        Output += Chunk;
        Offset += Chunk;
        Length -= Chunk;
    }

    return 1;
}

/*
 * Catalog trust. Windows signs most of its files through catalogs rather than in the
 * file: the system catalog directory holds PKCS#7-signed lists of image digests. A
 * catalog is read and verified once, the first time an image is not trusted otherwise
 * and the catalog is new; its SHA-256 PE digests are then kept for the boot.
 */
#define MI_CI_CATALOG_DIRECTORY L"\\SystemRoot\\System32\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
#define MI_CI_MAX_CATALOG (32 * 1024 * 1024)
#define MI_CI_DIRECTORY_BUFFER 4096

typedef struct _MI_CI_CATALOG_SEEN
{
    struct _MI_CI_CATALOG_SEEN *Next;
    LARGE_INTEGER Size;
    LARGE_INTEGER LastWrite;
    USHORT NameLength;
    WCHAR Name[ANYSIZE_ARRAY];
} MI_CI_CATALOG_SEEN, *PMI_CI_CATALOG_SEEN;

typedef struct _MI_CI_DIGESTS
{
    PUCHAR Digests;
    SIZE_T Count;
    SIZE_T Capacity;
    BOOLEAN Failed;
} MI_CI_DIGESTS, *PMI_CI_DIGESTS;

static volatile LONG MiCiCatalogLockState;
/* a resource, not a guarded mutex: the catalog is read with the lock held, and I/O completion needs APCs */
static ERESOURCE MiCiCatalogLock;
static PMI_CI_CATALOG_SEEN MiCiCatalogsSeen;
static MI_CI_DIGESTS MiCiCatalogDigests;

static
VOID
MiCiAcquireCatalogLock(VOID)
{
    if (MiCiCatalogLockState != 2)
    {
        if (InterlockedCompareExchange(&MiCiCatalogLockState, 1, 0) == 0)
        {
            ExInitializeResourceLite(&MiCiCatalogLock);
            InterlockedExchange(&MiCiCatalogLockState, 2);
        }
        while (MiCiCatalogLockState != 2)
            YieldProcessor();
    }
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&MiCiCatalogLock, TRUE);
}

static
void
MiCiAddCatalogMember(void *Context, const unsigned char Digest[32])
{
    PMI_CI_DIGESTS Digests = Context;
    PUCHAR Grown;

    if (Digests->Failed)
        return;
    if (Digests->Count == Digests->Capacity)
    {
        SIZE_T Capacity = Digests->Capacity ? Digests->Capacity * 2 : 256;

        Grown = ExAllocatePoolWithTag(PagedPool, Capacity * 32, TAG_CODE_INTEGRITY);
        if (Grown == NULL)
        {
            Digests->Failed = TRUE;
            return;
        }
        if (Digests->Count)
            RtlCopyMemory(Grown, Digests->Digests, Digests->Count * 32);
        if (Digests->Digests)
            ExFreePoolWithTag(Digests->Digests, TAG_CODE_INTEGRITY);
        Digests->Digests = Grown;
        Digests->Capacity = Capacity;
    }
    RtlCopyMemory(Digests->Digests + Digests->Count * 32, Digest, 32);
    Digests->Count++;
}

static
BOOLEAN
MiCiCatalogListsDigest(
    _In_reads_bytes_(32) const UCHAR *Digest)
{
    SIZE_T Index;

    for (Index = 0; Index < MiCiCatalogDigests.Count; Index++)
    {
        if (RtlCompareMemory(MiCiCatalogDigests.Digests + Index * 32, Digest, 32) == 32)
            return TRUE;
    }
    return FALSE;
}

static
BOOLEAN
MiCiCatalogSeen(
    _In_ PFILE_DIRECTORY_INFORMATION Entry)
{
    PMI_CI_CATALOG_SEEN Seen;

    for (Seen = MiCiCatalogsSeen; Seen != NULL; Seen = Seen->Next)
    {
        if (Seen->NameLength == Entry->FileNameLength &&
            Seen->Size.QuadPart == Entry->EndOfFile.QuadPart &&
            Seen->LastWrite.QuadPart == Entry->LastWriteTime.QuadPart &&
            RtlCompareMemory(Seen->Name, Entry->FileName, Seen->NameLength) == Seen->NameLength)
        {
            return TRUE;
        }
    }
    return FALSE;
}

/* Reads one catalog and adds its members if Microsoft signed it */
static
VOID
MiCiLoadCatalog(
    _In_ HANDLE Directory,
    _In_ PFILE_DIRECTORY_INFORMATION Entry,
    _In_ ULONG64 Now)
{
    UNICODE_STRING Name;
    OBJECT_ATTRIBUTES Attributes;
    IO_STATUS_BLOCK Io;
    HANDLE Handle;
    PFILE_OBJECT FileObject;
    MI_CI_FILE File = { NULL, NULL, STATUS_SUCCESS };
    MI_CI_DIGESTS Found = { NULL, 0, 0, FALSE };
    PUCHAR Data = NULL;
    SIZE_T Size = (SIZE_T)Entry->EndOfFile.QuadPart;
    SIZE_T Index;
    NTSTATUS Status;

    Name.Buffer = Entry->FileName;
    Name.Length = Name.MaximumLength = (USHORT)Entry->FileNameLength;
    InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, Directory, NULL);
    Status = ZwOpenFile(&Handle, FILE_READ_DATA | SYNCHRONIZE, &Attributes, &Io,
                        FILE_SHARE_READ | FILE_SHARE_DELETE,
                        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(Status))
        return;
    Status = ObReferenceObjectByHandle(Handle, FILE_READ_DATA, IoFileObjectType, KernelMode,
                                       (PVOID *)&FileObject, NULL);
    ZwClose(Handle);
    if (!NT_SUCCESS(Status))
        return;

    File.File = FileObject;
    File.Bounce = ExAllocatePoolWithTag(NonPagedPool, MI_CI_CHUNK, TAG_CODE_INTEGRITY);
    Data = ExAllocatePoolWithTag(PagedPool, Size, TAG_CODE_INTEGRITY);
    if (File.Bounce != NULL && Data != NULL && MiCiReadFile(&File, 0, Data, Size) &&
        CiVerifyMicrosoftCatalog(Data, Size, Now, MiCiAddCatalogMember, &Found) && !Found.Failed)
    {
        for (Index = 0; Index < Found.Count; Index++)
            MiCiAddCatalogMember(&MiCiCatalogDigests, Found.Digests + Index * 32);
    }
    else
    {
        DbgPrint("MM: catalog %wZ is not trusted\n", &Name);
    }

    if (Found.Digests)
        ExFreePoolWithTag(Found.Digests, TAG_CODE_INTEGRITY);
    if (Data)
        ExFreePoolWithTag(Data, TAG_CODE_INTEGRITY);
    if (File.Bounce)
        ExFreePoolWithTag(File.Bounce, TAG_CODE_INTEGRITY);
    ObDereferenceObject(FileObject);
}

/* Loads the catalogs that are new since the last look; the caller holds the catalog lock */
static
VOID
MiCiLoadNewCatalogs(
    _In_ ULONG64 Now)
{
    UNICODE_STRING Path = RTL_CONSTANT_STRING(MI_CI_CATALOG_DIRECTORY);
    UNICODE_STRING Pattern = RTL_CONSTANT_STRING(L"*.cat");
    OBJECT_ATTRIBUTES Attributes;
    IO_STATUS_BLOCK Io;
    HANDLE Directory;
    PUCHAR Buffer;
    PFILE_DIRECTORY_INFORMATION Entry;
    PMI_CI_CATALOG_SEEN Seen;
    BOOLEAN Restart = TRUE;
    NTSTATUS Status;

    InitializeObjectAttributes(&Attributes, &Path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    Status = ZwOpenFile(&Directory, FILE_LIST_DIRECTORY | SYNCHRONIZE, &Attributes, &Io,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(Status))
        return;

    Buffer = ExAllocatePoolWithTag(PagedPool, MI_CI_DIRECTORY_BUFFER, TAG_CODE_INTEGRITY);
    if (Buffer == NULL)
    {
        ZwClose(Directory);
        return;
    }

    for (;;)
    {
        Status = ZwQueryDirectoryFile(Directory, NULL, NULL, NULL, &Io, Buffer, MI_CI_DIRECTORY_BUFFER,
                                      FileDirectoryInformation, FALSE, Restart ? &Pattern : NULL, Restart);
        Restart = FALSE;
        if (!NT_SUCCESS(Status))
            break;

        for (Entry = (PFILE_DIRECTORY_INFORMATION)Buffer;;
             Entry = (PFILE_DIRECTORY_INFORMATION)((PUCHAR)Entry + Entry->NextEntryOffset))
        {
            if (!(Entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                Entry->EndOfFile.QuadPart > 0 && Entry->EndOfFile.QuadPart <= MI_CI_MAX_CATALOG &&
                Entry->FileNameLength <= MAXUSHORT - sizeof(WCHAR) &&
                !MiCiCatalogSeen(Entry))
            {
                Seen = ExAllocatePoolWithTag(PagedPool,
                                             FIELD_OFFSET(MI_CI_CATALOG_SEEN, Name) + Entry->FileNameLength,
                                             TAG_CODE_INTEGRITY);
                if (Seen != NULL)
                {
                    Seen->Size = Entry->EndOfFile;
                    Seen->LastWrite = Entry->LastWriteTime;
                    Seen->NameLength = (USHORT)Entry->FileNameLength;
                    RtlCopyMemory(Seen->Name, Entry->FileName, Entry->FileNameLength);
                    Seen->Next = MiCiCatalogsSeen;
                    MiCiCatalogsSeen = Seen;
                    MiCiLoadCatalog(Directory, Entry, Now);
                }
            }
            if (Entry->NextEntryOffset == 0)
                break;
        }
    }

    ExFreePoolWithTag(Buffer, TAG_CODE_INTEGRITY);
    ZwClose(Directory);
}

static
BOOLEAN
MiCiCatalogTrustsImage(
    _In_ PMI_CI_FILE File,
    _In_ ULONG64 Size,
    _In_ ULONG64 Now)
{
    UCHAR Digest[32];
    BOOLEAN Listed;

    if (!CiImageDigest(MiCiReadFile, File, Size, Digest))
        return FALSE;

    MiCiAcquireCatalogLock();
    Listed = MiCiCatalogListsDigest(Digest);
    if (!Listed)
    {
        MiCiLoadNewCatalogs(Now);
        Listed = MiCiCatalogListsDigest(Digest);
    }
    ExReleaseResourceLite(&MiCiCatalogLock);
    KeLeaveCriticalRegion();
    return Listed;
}

static
NTSTATUS
MiVerifyImageSigning(
    _In_ PFILE_OBJECT FileObject,
    _Out_ PBOOLEAN VerifiedOut)
{
    MI_CI_FILE File = { FileObject, NULL, STATUS_SUCCESS };
    SIZE_T Low = 0, High = RTL_NUMBER_OF(MiSystemImageCatalog), Middle;
    LARGE_INTEGER Size, Time;
    BOOLEAN Verified = FALSE;
    ULONGLONG Extent = 0;
    UCHAR Digest[32];
    NTSTATUS Status;

    PAGED_CODE();

    *VerifiedOut = FALSE;

    Status = FsRtlGetFileSize(FileObject, &Size);
    if (!NT_SUCCESS(Status))
        return Status;

    if (Size.QuadPart <= 0)
        return STATUS_INVALID_IMAGE_FORMAT;

    File.Bounce = ExAllocatePoolWithTag(NonPagedPool, MI_CI_CHUNK, TAG_CODE_INTEGRITY);
    if (File.Bounce == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (!CiCatalogImage(MiCiReadFile, &File, Size.QuadPart, &Extent, NULL))
    {
        if (!NT_SUCCESS(File.Status))
        {
            ExFreePoolWithTag(File.Bounce, TAG_CODE_INTEGRITY);
            return File.Status;
        }
        Extent = 0;
    }

    while (Low < High)
    {
        Middle = Low + (High - Low) / 2;
        if (MiSystemImageCatalog[Middle].Size < Extent)
            Low = Middle + 1;
        else
            High = Middle;
    }

    if (Extent != 0 && Low < RTL_NUMBER_OF(MiSystemImageCatalog) && MiSystemImageCatalog[Low].Size == Extent)
    {
        if (!CiCatalogImage(MiCiReadFile, &File, Size.QuadPart, &Extent, Digest))
        {
            ExFreePoolWithTag(File.Bounce, TAG_CODE_INTEGRITY);
            return NT_SUCCESS(File.Status) ? STATUS_INSUFFICIENT_RESOURCES : File.Status;
        }

        while (Low < RTL_NUMBER_OF(MiSystemImageCatalog) && MiSystemImageCatalog[Low].Size == Extent)
        {
            if (RtlCompareMemory(Digest, MiSystemImageCatalog[Low].Hash, sizeof(Digest)) == sizeof(Digest))
            {
                Verified = TRUE;
                break;
            }
            ++Low;
        }
    }

    if (!Verified)
    {
        KeQuerySystemTime(&Time);
        Verified = CiVerifyMicrosoftImage(MiCiReadFile, &File, Size.QuadPart,
                                          Time.QuadPart / 10000000ULL - 11644473600ULL);
        if (!Verified && NT_SUCCESS(File.Status))
        {
            Verified = MiCiCatalogTrustsImage(&File, Size.QuadPart,
                                              Time.QuadPart / 10000000ULL - 11644473600ULL);
        }
    }

    ExFreePoolWithTag(File.Bounce, TAG_CODE_INTEGRITY);

    if (!NT_SUCCESS(File.Status))
        return File.Status;

    *VerifiedOut = Verified;
    return STATUS_SUCCESS;
}

NTSTATUS
MiValidateImageSigningPolicy(
    _In_ PFILE_OBJECT FileObject,
    _Inout_ PLONG SigningState)
{
    ULONG Policy = PsGetProcessMitigationPolicyFlags(PsGetCurrentProcess(), PSP_SIGNATURE_POLICY);
    BOOLEAN Verified;
    NTSTATUS Status;
    LONG State;

    PAGED_CODE();

    if (!(Policy & 9) || ExGetPreviousMode() != UserMode)
        return STATUS_SUCCESS;

    State = InterlockedCompareExchange(SigningState, MI_IMAGE_SIGNING_UNKNOWN, MI_IMAGE_SIGNING_UNKNOWN);
    if (State == MI_IMAGE_SIGNING_UNKNOWN)
    {
        Status = MiVerifyImageSigning(FileObject, &Verified);
        if (!NT_SUCCESS(Status))
            return Status;

        State = Verified ? MI_IMAGE_SIGNING_VERIFIED : MI_IMAGE_SIGNING_UNVERIFIED;
        InterlockedCompareExchange(SigningState, State, MI_IMAGE_SIGNING_UNKNOWN);
    }

    ASSERT(State == MI_IMAGE_SIGNING_VERIFIED || State == MI_IMAGE_SIGNING_UNVERIFIED);

    if (State == MI_IMAGE_SIGNING_VERIFIED)
        return STATUS_SUCCESS;

    return (Policy & 1) ? STATUS_INVALID_IMAGE_HASH : STATUS_SUCCESS;
}
