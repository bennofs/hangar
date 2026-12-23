#pragma once

#include <nix/fetchers/cache.hh>
#include <nix/fetchers/fetch-settings.hh>
#include <nix/fetchers/git-utils.hh>
#include <nix/util/archive.hh>

// Only consume canonical NARs re-encoded from the coordinator's catalog.
// Use the exact same object sink and cache API as the guest's GitHub fetcher.
static void cacheSource(const char * descriptor)
{
    using namespace nix;
    fetchers::Settings settings;
    auto input = nlohmann::json::parse(descriptor);
    auto rev = input.at("Key").get<std::string>();
    auto modified = input.at("LastModified").get<uint64_t>();
    auto repo = settings.getTarballCache();
    auto sink = repo->getFileSystemObjectSink();
    FdSource source(STDIN_FILENO);
    parseDump(*sink, source);
    auto tree = sink->flush();
    repo->flush();
    auto cache = settings.getCache();
    if (rev.starts_with("https://") || rev.starts_with("http://")) {
        cache->upsert({"tarball", {{"url", rev}}},
            {{"treeHash", tree.gitRev()}, {"lastModified", modified}, {"etag", std::string{}}});
        return;
    }
    fetchers::Cache::Key key{"gitRevToTreeHash", {{"rev", rev}}};
    if (auto old = cache->lookup(key); old && fetchers::getStrAttr(*old, "treeHash") != tree.gitRev())
        throw Error("conflicting cached revision");
    cache->upsert(key, {{"treeHash", tree.gitRev()}});
    cache->upsert({"gitRevToLastModified", {{"rev", rev}}}, {{"lastModified", modified}});
}
