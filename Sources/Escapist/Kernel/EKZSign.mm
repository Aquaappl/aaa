// Escapist — ZSign calls (see EKZSign.h).
#include "EKZSign.h"
#include "openssl.h"
#include "macho.h"
#include <string>

void *EKZSignAssetCreate(const void *p12, int length, const char *password)
{
    ZSignAsset *asset = new ZSignAsset();
    std::string pass(password ? password : "");
    if (!asset->InitSimple(p12, length, NULL, 0, pass)) {
        delete asset;
        return NULL;
    }
    return asset;
}

void EKZSignAssetFree(void *asset)
{
    delete (ZSignAsset *)asset;
}

bool EKZSignFile(void *asset, const char *path, const char *bundleID)
{
    if (asset == NULL || path == NULL) return false;
    ZMachO macho;
    if (!macho.Init(path)) return false;
    return macho.Sign((ZSignAsset *)asset, true, std::string(bundleID ? bundleID : ""), "", "", "");
}
