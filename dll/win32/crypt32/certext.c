/*
 * PROJECT:     LiberNT crypt32
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     CRL/CTL links, chain lists, strong-hash policy, default contexts, key identifier
 *              properties, server OCSP responses and the other Windows Vista+ exports that
 *              programs import statically (SQL Server's secforwarder.dll imports all of these).
 *
 * Where LiberNT has the machinery the function does the work. Where a feature does not exist
 * here - no key identifier store, no OCSP stapling cache, no sorted CTL encoding - the function
 * reports what Windows reports when there is nothing to find, never a made-up success.
 */

#include "precomp.h"
#include <wine/debug.h>

WINE_DEFAULT_DEBUG_CHANNEL(crypt);

/* -- CRL and CTL links ----------------------------------------------------------------------- */

/* A link refers to the original context instead of copying it, as CertAddCertificateLinkToStore
 * does for certificates. Links cannot be added to a collection store. */
static BOOL add_link(WINECRYPT_CERTSTORE *store, const void *ctx, DWORD disposition,
                     const void **ret_ctx, BOOL crl)
{
    context_t *ret_context = NULL;
    BOOL ret;

    if (!store || store->dwMagic != WINE_CRYPTCERTSTORE_MAGIC || !ctx)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    if (store->type == StoreTypeCollection)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    if (disposition == CERT_STORE_ADD_NEW)
    {
        const void *existing = crl
            ? (const void *)CertFindCRLInStore(store, 0, 0, CRL_FIND_EXISTING, ctx, NULL)
            : (const void *)CertFindCTLInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                               CTL_FIND_EXISTING, ctx, NULL);
        if (existing)
        {
            if (crl) CertFreeCRLContext(existing); else CertFreeCTLContext(existing);
            SetLastError(CRYPT_E_EXISTS);
            return FALSE;
        }
    }
    else if (disposition < CERT_STORE_ADD_NEW || disposition > CERT_STORE_ADD_NEWER_INHERIT_PROPERTIES)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }

    if (crl)
        ret = store->vtbl->crls.addContext(store, context_from_ptr(ctx), NULL, ret_ctx ? &ret_context : NULL, TRUE);
    else
        ret = store->vtbl->ctls.addContext(store, context_from_ptr(ctx), NULL, ret_ctx ? &ret_context : NULL, TRUE);
    if (ret && ret_ctx)
        *ret_ctx = context_ptr(ret_context);
    return ret;
}

BOOL WINAPI CertAddCRLLinkToStore(HCERTSTORE hCertStore, PCCRL_CONTEXT pCrlContext,
                                  DWORD dwAddDisposition, PCCRL_CONTEXT *ppStoreContext)
{
    TRACE("(%p, %p, %08lx, %p)\n", hCertStore, pCrlContext, dwAddDisposition, ppStoreContext);
    return add_link(hCertStore, pCrlContext, dwAddDisposition, (const void **)ppStoreContext, TRUE);
}

BOOL WINAPI CertAddCTLLinkToStore(HCERTSTORE hCertStore, PCCTL_CONTEXT pCtlContext,
                                  DWORD dwAddDisposition, PCCTL_CONTEXT *ppStoreContext)
{
    TRACE("(%p, %p, %08lx, %p)\n", hCertStore, pCtlContext, dwAddDisposition, ppStoreContext);
    return add_link(hCertStore, pCtlContext, dwAddDisposition, (const void **)ppStoreContext, FALSE);
}

/* -- Chain lists ------------------------------------------------------------------------------ */

/* Frees the array CertSelectCertificateChains returns: every chain, then the array. */
void WINAPI CertFreeCertificateChainList(PCCERT_CHAIN_CONTEXT *prgpSelection)
{
    PCCERT_CHAIN_CONTEXT *chain;

    TRACE("(%p)\n", prgpSelection);
    if (!prgpSelection)
        return;
    for (chain = prgpSelection; *chain; chain++)
        CertFreeCertificateChain(*chain);
    LocalFree(prgpSelection);
}

/* Builds a chain for every end-entity certificate in hStore that has a private key and whose chain
 * builds without a trust error. The selection criteria (EKU, key usage, issuer and so on) are not
 * evaluated; a call that passes any is refused rather than answered with an unfiltered list. */
BOOL WINAPI CertSelectCertificateChains(LPCGUID pSelectionContext, DWORD dwFlags,
                                        PCCERT_SELECT_CHAIN_PARA pChainParameters, DWORD cCriteria,
                                        PCCERT_SELECT_CRITERIA rgpCriteria, HCERTSTORE hStore,
                                        PDWORD pcSelection, PCCERT_CHAIN_CONTEXT **pprgpSelection)
{
    PCCERT_CONTEXT cert = NULL;
    PCCERT_CHAIN_CONTEXT *list = NULL;
    DWORD count = 0, capacity = 0;
    CERT_CHAIN_PARA para = { sizeof(para) };

    TRACE("(%s, %08lx, %p, %lu, %p, %p, %p, %p)\n", debugstr_guid(pSelectionContext), dwFlags,
          pChainParameters, cCriteria, rgpCriteria, hStore, pcSelection, pprgpSelection);

    if (!pcSelection || !pprgpSelection || !hStore)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    *pcSelection = 0;
    *pprgpSelection = NULL;
    if (cCriteria)
    {
        FIXME("selection criteria are not evaluated\n");
        SetLastError(ERROR_NOT_SUPPORTED);
        return FALSE;
    }

    while ((cert = CertEnumCertificatesInStore(hStore, cert)))
    {
        PCCERT_CHAIN_CONTEXT chain = NULL;
        DWORD size = 0;

        if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &size))
            continue;
        if (!CertGetCertificateChain(pChainParameters ? pChainParameters->hChainEngine : NULL, cert,
                                     NULL, pChainParameters ? pChainParameters->hAdditionalStore : NULL,
                                     pChainParameters && pChainParameters->pChainPara ? pChainParameters->pChainPara : &para,
                                     0, NULL, &chain))
            continue;
        if (chain->TrustStatus.dwErrorStatus & ~CERT_TRUST_IS_NOT_TIME_VALID)
        {
            CertFreeCertificateChain(chain);
            continue;
        }
        if (count + 1 >= capacity)
        {
            PCCERT_CHAIN_CONTEXT *grown;
            capacity = capacity ? capacity * 2 : 8;
            grown = list ? LocalReAlloc(list, capacity * sizeof(*list), LMEM_MOVEABLE | LMEM_ZEROINIT)
                         : LocalAlloc(LPTR, capacity * sizeof(*list));
            if (!grown)
            {
                CertFreeCertificateChain(chain);
                CertFreeCertificateContext(cert);
                CertFreeCertificateChainList(list);
                SetLastError(ERROR_OUTOFMEMORY);
                return FALSE;
            }
            list = grown;
        }
        list[count++] = chain;
        list[count] = NULL;
    }

    *pcSelection = count;
    *pprgpSelection = list;
    return TRUE;
}

/* -- Strong hash policy ----------------------------------------------------------------------- */

static BOOL hash_in_list(LPCWSTR list, LPCWSTR hash)
{
    /* "RSA/SHA256;ECDSA/SHA256" - match the part after each '/' */
    const WCHAR *p = list;
    size_t len = wcslen(hash);

    while (p && *p)
    {
        const WCHAR *end = wcschr(p, L';');
        const WCHAR *slash = wcschr(p, L'/');
        size_t seglen;

        if (!end) end = p + wcslen(p);
        if (slash && slash < end) p = slash + 1;
        seglen = end - p;
        if (seglen == len && !_wcsnicmp(p, hash, len))
            return TRUE;
        p = *end ? end + 1 : NULL;
    }
    return FALSE;
}

BOOL WINAPI CertIsStrongHashToSign(PCCERT_STRONG_SIGN_PARA pStrongSignPara, LPCWSTR pwszCNGHashAlgid,
                                   PCCERT_CONTEXT pSigningCert)
{
    TRACE("(%p, %s, %p)\n", pStrongSignPara, debugstr_w(pwszCNGHashAlgid), pSigningCert);

    if (!pStrongSignPara || !pwszCNGHashAlgid)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    switch (pStrongSignPara->dwInfoChoice)
    {
    case CERT_STRONG_SIGN_SERIALIZED_INFO_CHOICE:
        if (pStrongSignPara->pSerializedInfo &&
            hash_in_list(pStrongSignPara->pSerializedInfo->pwszCNGSignHashAlgids, pwszCNGHashAlgid))
            return TRUE;
        break;
    case CERT_STRONG_SIGN_OID_INFO_CHOICE:
        /* szOID_CERT_STRONG_SIGN_OS_1 and OS_CURRENT: SHA-256, SHA-384 and SHA-512 */
        if (pStrongSignPara->pszOID &&
            (!strcmp(pStrongSignPara->pszOID, szOID_CERT_STRONG_SIGN_OS_1) ||
             !strcmp(pStrongSignPara->pszOID, szOID_CERT_STRONG_SIGN_OS_CURRENT)) &&
            (!_wcsicmp(pwszCNGHashAlgid, BCRYPT_SHA256_ALGORITHM) ||
             !_wcsicmp(pwszCNGHashAlgid, BCRYPT_SHA384_ALGORITHM) ||
             !_wcsicmp(pwszCNGHashAlgid, BCRYPT_SHA512_ALGORITHM)))
            return TRUE;
        break;
    default:
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    SetLastError(NTE_BAD_ALGID);
    return FALSE;
}

/* -- Default contexts ------------------------------------------------------------------------- */

/* CryptInstallDefaultContext registers a provider handle to be used for a signature or public-key
 * algorithm OID. The registration is kept and removed again by CryptUninstallDefaultContext; the
 * message functions here choose their provider themselves, so nothing else consults it yet. */
struct default_context
{
    DWORD magic;
    HCRYPTPROV prov;
    DWORD type;
    DWORD flags;
};
#define DEFAULT_CONTEXT_MAGIC 0x44454643 /* "DEFC" */

BOOL WINAPI CryptInstallDefaultContext(HCRYPTPROV hCryptProv, DWORD dwDefaultType, const void *pvDefaultPara,
                                       DWORD dwFlags, void *pvReserved, HCRYPTDEFAULTCONTEXT *phDefaultContext)
{
    struct default_context *ctx;

    TRACE("(%Ix, %lu, %p, %08lx, %p, %p)\n", hCryptProv, dwDefaultType, pvDefaultPara, dwFlags, pvReserved,
          phDefaultContext);

    if (!hCryptProv || !phDefaultContext ||
        (dwDefaultType != CRYPT_DEFAULT_CONTEXT_CERT_SIGN_OID &&
         dwDefaultType != CRYPT_DEFAULT_CONTEXT_MULTI_CERT_SIGN_OID))
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    if (!(ctx = CryptMemAlloc(sizeof(*ctx))))
    {
        SetLastError(ERROR_OUTOFMEMORY);
        return FALSE;
    }
    ctx->magic = DEFAULT_CONTEXT_MAGIC;
    ctx->prov = hCryptProv;
    ctx->type = dwDefaultType;
    ctx->flags = dwFlags;
    *phDefaultContext = ctx;
    return TRUE;
}

BOOL WINAPI CryptUninstallDefaultContext(HCRYPTDEFAULTCONTEXT hDefaultContext, DWORD dwFlags, void *pvReserved)
{
    struct default_context *ctx = hDefaultContext;

    TRACE("(%p, %08lx, %p)\n", hDefaultContext, dwFlags, pvReserved);

    if (!ctx || ctx->magic != DEFAULT_CONTEXT_MAGIC)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    ctx->magic = 0;
    if (ctx->flags & CRYPT_DEFAULT_CONTEXT_AUTO_RELEASE_FLAG)
        CryptReleaseContext(ctx->prov, 0);
    CryptMemFree(ctx);
    return TRUE;
}

/* -- Key identifiers -------------------------------------------------------------------------- */

/* The key identifier of a CSP public key blob is the SHA-1 hash of its encoded public key info,
 * which is what CertGetCertificateContextProperty(CERT_KEY_IDENTIFIER_PROP_ID) computes too. */
BOOL WINAPI CryptCreateKeyIdentifierFromCSP(DWORD dwCertEncodingType, LPCSTR pszPubKeyOID,
                                            const PUBLICKEYSTRUC *pPubKeyStruc, DWORD cbPubKeyStruc,
                                            DWORD dwFlags, void *pvReserved, BYTE *pbHash, DWORD *pcbHash)
{
    BYTE *encoded = NULL;
    DWORD size = 0;
    CERT_PUBLIC_KEY_INFO info;
    BOOL ret;

    TRACE("(%08lx, %s, %p, %lu, %08lx, %p, %p, %p)\n", dwCertEncodingType, debugstr_a(pszPubKeyOID),
          pPubKeyStruc, cbPubKeyStruc, dwFlags, pvReserved, pbHash, pcbHash);

    if (!pPubKeyStruc || !pcbHash || (dwCertEncodingType & CERT_ENCODING_TYPE_MASK) != X509_ASN_ENCODING)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    if (pPubKeyStruc->bType != PUBLICKEYBLOB ||
        (pszPubKeyOID && strcmp(pszPubKeyOID, szOID_RSA_RSA)) ||
        (GET_ALG_CLASS(pPubKeyStruc->aiKeyAlg) != ALG_CLASS_SIGNATURE &&
         GET_ALG_CLASS(pPubKeyStruc->aiKeyAlg) != ALG_CLASS_KEY_EXCHANGE))
    {
        SetLastError(NTE_BAD_ALGID);
        return FALSE;
    }
    /* RSA public key blob -> X.509 RSAPublicKey */
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, pPubKeyStruc, CRYPT_ENCODE_ALLOC_FLAG,
                             NULL, &encoded, &size))
        return FALSE;
    memset(&info, 0, sizeof(info));
    info.Algorithm.pszObjId = (LPSTR)szOID_RSA_RSA;
    info.PublicKey.cbData = size;
    info.PublicKey.pbData = encoded;
    ret = CryptHashPublicKeyInfo(0, CALG_SHA1, 0, X509_ASN_ENCODING, &info, pbHash, pcbHash);
    LocalFree(encoded);
    return ret;
}

/* LiberNT keeps no key identifier property store (Windows' is in the user and machine profiles,
 * written by CryptSetKeyIdentifierProperty). So no identifier has properties: enumeration visits
 * nothing and succeeds, a lookup finds nothing. */
BOOL WINAPI CryptEnumKeyIdentifierProperties(const CRYPT_HASH_BLOB *pKeyIdentifier, DWORD dwPropId, DWORD dwFlags,
                                             LPCWSTR pwszComputerName, void *pvReserved, void *pvArg,
                                             PFN_CRYPT_ENUM_KEYID_PROP pfnEnum)
{
    TRACE("(%p, %lu, %08lx, %s, %p, %p, %p)\n", pKeyIdentifier, dwPropId, dwFlags, debugstr_w(pwszComputerName),
          pvReserved, pvArg, pfnEnum);
    if (!pfnEnum)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI CryptGetKeyIdentifierProperty(const CRYPT_HASH_BLOB *pKeyIdentifier, DWORD dwPropId, DWORD dwFlags,
                                          LPCWSTR pwszComputerName, void *pvReserved, void *pvData, DWORD *pcbData)
{
    TRACE("(%p, %lu, %08lx, %s, %p, %p, %p)\n", pKeyIdentifier, dwPropId, dwFlags, debugstr_w(pwszComputerName),
          pvReserved, pvData, pcbData);
    if (!pKeyIdentifier || !pcbData)
    {
        SetLastError(E_INVALIDARG);
        return FALSE;
    }
    SetLastError(CRYPT_E_NOT_FOUND);
    return FALSE;
}

/* -- CTL entries ------------------------------------------------------------------------------ */

/* Not implemented: a CTL entry carrying the certificate's properties as attributes needs the
 * property serialisation Windows uses for CTL attributes. */
BOOL WINAPI CertCreateCTLEntryFromCertificateContextProperties(PCCERT_CONTEXT pCertContext, DWORD cOptAttr,
                                                               PCRYPT_ATTRIBUTE rgOptAttr, DWORD dwFlags,
                                                               void *pvReserved, PCTL_ENTRY pCtlEntry,
                                                               DWORD *pcbCtlEntry)
{
    FIXME("(%p, %lu, %p, %08lx, %p, %p, %p): not implemented\n", pCertContext, cOptAttr, rgOptAttr, dwFlags,
          pvReserved, pCtlEntry, pcbCtlEntry);
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CertSetCertificateContextPropertiesFromCTLEntry(PCCERT_CONTEXT pCertContext, PCTL_ENTRY pCtlEntry,
                                                            DWORD dwFlags)
{
    FIXME("(%p, %p, %08lx): not implemented\n", pCertContext, pCtlEntry, dwFlags);
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

/* Sorted CTLs (CTLs encoded with CMSG_ENCODE_SORTED_CTL_FLAG) are not produced or indexed here, so
 * there is no sorted subject list to walk: the end of the list is reached at once. */
BOOL WINAPI CertEnumSubjectInSortedCTL(PCCTL_CONTEXT pCtlContext, void **ppvNextSubject,
                                       PCRYPT_DER_BLOB pSubjectIdentifier, PCRYPT_DER_BLOB pEncodedAttributes)
{
    TRACE("(%p, %p, %p, %p)\n", pCtlContext, ppvNextSubject, pSubjectIdentifier, pEncodedAttributes);
    SetLastError(CRYPT_E_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI CertFindSubjectInSortedCTL(PCRYPT_DATA_BLOB pSubjectIdentifier, PCCTL_CONTEXT pCtlContext,
                                       DWORD dwFlags, void *pvReserved, PCRYPT_DER_BLOB pEncodedAttributes)
{
    TRACE("(%p, %p, %08lx, %p, %p)\n", pSubjectIdentifier, pCtlContext, dwFlags, pvReserved, pEncodedAttributes);
    SetLastError(CRYPT_E_NOT_FOUND);
    return FALSE;
}

/* -- Chain engine, logos ---------------------------------------------------------------------- */

/* The chain engine here keeps no cache of URL retrievals or store snapshots to resynchronise: every
 * CertGetCertificateChain reads the stores afresh. */
BOOL WINAPI CertResyncCertificateChainEngine(HCERTCHAINENGINE hChainEngine)
{
    TRACE("(%p)\n", hChainEngine);
    return TRUE;
}

/* Logotype and biometric extensions are not decoded here, so no certificate has any to retrieve. */
BOOL WINAPI CertRetrieveLogoOrBiometricInfo(PCCERT_CONTEXT pCertContext, LPCSTR lpszLogoOrBiometricType,
                                            DWORD dwRetrievalFlags, DWORD dwTimeout, DWORD dwFlags,
                                            void *pvReserved, BYTE **ppbData, DWORD *pcbData,
                                            LPWSTR *ppwszMimeType)
{
    TRACE("(%p, %p, %08lx, %lu, %08lx, %p, %p, %p, %p)\n", pCertContext, lpszLogoOrBiometricType,
          dwRetrievalFlags, dwTimeout, dwFlags, pvReserved, ppbData, pcbData, ppwszMimeType);
    if (ppbData) *ppbData = NULL;
    if (pcbData) *pcbData = 0;
    if (ppwszMimeType) *ppwszMimeType = NULL;
    SetLastError(CRYPT_E_NOT_FOUND);
    return FALSE;
}

/* -- Server OCSP responses -------------------------------------------------------------------- */

/* OCSP stapling for TLS servers is not provided: there is no OCSP retrieval to staple from, so a
 * server OCSP response cannot be opened, exactly as on Windows for a chain without an OCSP URL. */
HCERT_SERVER_OCSP_RESPONSE WINAPI CertOpenServerOcspResponse(PCCERT_CHAIN_CONTEXT pChainContext, DWORD dwFlags,
                                                             PCERT_SERVER_OCSP_RESPONSE_OPEN_PARA pOpenPara)
{
    TRACE("(%p, %08lx, %p)\n", pChainContext, dwFlags, pOpenPara);
    SetLastError(CRYPT_E_NOT_IN_REVOCATION_DATABASE);
    return NULL;
}

void WINAPI CertAddRefServerOcspResponse(HCERT_SERVER_OCSP_RESPONSE hServerOcspResponse)
{
    TRACE("(%p)\n", hServerOcspResponse);
}

void WINAPI CertCloseServerOcspResponse(HCERT_SERVER_OCSP_RESPONSE hServerOcspResponse, DWORD dwFlags)
{
    TRACE("(%p, %08lx)\n", hServerOcspResponse, dwFlags);
}

PCCERT_SERVER_OCSP_RESPONSE_CONTEXT WINAPI CertGetServerOcspResponseContext(HCERT_SERVER_OCSP_RESPONSE hServerOcspResponse,
                                                                           DWORD dwFlags, void *pvReserved)
{
    TRACE("(%p, %08lx, %p)\n", hServerOcspResponse, dwFlags, pvReserved);
    SetLastError(CRYPT_E_NOT_FOUND);
    return NULL;
}

void WINAPI CertAddRefServerOcspResponseContext(PCCERT_SERVER_OCSP_RESPONSE_CONTEXT pServerOcspResponseContext)
{
    TRACE("(%p)\n", pServerOcspResponseContext);
}

void WINAPI CertFreeServerOcspResponseContext(PCCERT_SERVER_OCSP_RESPONSE_CONTEXT pServerOcspResponseContext)
{
    TRACE("(%p)\n", pServerOcspResponseContext);
}

/* -- Protected state -------------------------------------------------------------------------- */

BOOL WINAPI CryptUpdateProtectedState(PSID pOldSid, LPCWSTR pwszOldPassword, DWORD dwFlags,
                                      DWORD *pdwSuccessCount, DWORD *pdwFailureCount);

/* Re-protects the user's DPAPI master keys after a SID or password change. LiberNT's DPAPI
 * (protectdata.c) derives its keys without per-user master key files, so there is nothing to
 * re-protect and nothing fails. */
BOOL WINAPI CryptUpdateProtectedState(PSID pOldSid, LPCWSTR pwszOldPassword, DWORD dwFlags,
                                      DWORD *pdwSuccessCount, DWORD *pdwFailureCount)
{
    TRACE("(%p, %p, %08lx, %p, %p)\n", pOldSid, pwszOldPassword, dwFlags, pdwSuccessCount, pdwFailureCount);
    if (pdwSuccessCount) *pdwSuccessCount = 0;
    if (pdwFailureCount) *pdwFailureCount = 0;
    return TRUE;
}
