#pragma once

#include <future>
#include <mutex>
#include <sys/socket.h>
#include <nix/util/file-descriptor.hh>
#include <nix/store/keys.hh>
#include <nix/store/nar-info.hh>
#include <nix/store/store-open.hh>

namespace {
using namespace nix;

// Only the coordinator invokes this mode. Keep the binary cache open across
// the whole transaction so the signed narinfos also describe the streams.
void streamCache(const std::string & uri, char ** roots)
{
    logger = makeJSONLogger(STDERR_FILENO).release();
    auto cache = openStore(uri);
    auto keys = getDefaultPublicKeys();
    StorePathSet requested, closure;
    for (; *roots; ++roots)
        requested.insert(cache->parseStorePath(*roots));
    cache->computeFSClosure(requested, closure);
    auto infos = nlohmann::json::object();
    for (auto & path : closure) {
        auto info = cache->queryPathInfo(path);
        auto name = cache->printStorePath(path);
        if (info->path != path || !std::any_of(info->sigs.begin(), info->sigs.end(),
                [&](auto & sig) { return info->checkSignature(*cache, keys, sig); }))
            throw Error("missing trusted cache signature for '%s'", name);
        auto refs = nlohmann::json::array();
        for (auto & ref : info->references)
            refs.push_back(cache->printStorePath(ref));
        infos[name] = {{"NarHash", info->narHash.to_string(HashFormat::SRI, true)},
                       {"NarSize", info->narSize}, {"References", refs}};
    }
    std::cout << infos.dump() << std::endl;

    // The coordinator skips objects already in its catalog. Acknowledge each
    // path only after the NAR parser has checked its hash and written its data.
    std::string line;
    if (!std::getline(std::cin, line)) throw Error("missing cache selection");
    auto selection = nlohmann::json::parse(line);
    auto paths = selection.at("Paths").get<std::vector<std::string>>();
    auto lanes = selection.at("Lanes").get<size_t>();
    if (lanes > 16 || (!lanes && !paths.empty())) throw Error("invalid transfer count");
    Activity copies(*logger, actCopyPaths), verified(*logger, actVerifyPaths);
    uint64_t bytes = 0, download = 0, done = 0;
    for (auto & name : paths) {
        if (!infos.contains(name)) throw Error("unexpected cache path");
        auto info = cache->queryPathInfo(cache->parseStorePath(name));
        bytes += info->narSize;
        if (auto nar = dynamic_cast<const NarInfo *>(&*info)) download += nar->fileSize;
    }
    copies.setExpected(actCopyPath, bytes);
    if (download) copies.setExpected(actFileTransfer, download);
    std::mutex progress;
    size_t running = 0;
    auto transfer = [&](int fd, const std::string & name) {
        {
            std::lock_guard guard(progress);
            copies.progress(done, paths.size(), ++running);
        }
        auto path = cache->parseStorePath(name);
        auto size = cache->queryPathInfo(path)->narSize;
        Activity copy(*logger, lvlNotice, actCopyPath, "importing '" + name + "' into PMEM",
            {name, uri, "Pasiv PMEM"}, copies.id);
        FdSink out(fd);
        uint64_t sent = 0, reported = 0;
        LambdaSink sink([&](std::string_view chunk) {
            if (chunk.size() > size - sent) throw Error("oversized NAR for '%s'", name);
            out(chunk);
            sent += chunk.size();
            if (sent == size || sent - reported >= 1024 * 1024) {
                copy.progress(sent, size);
                reported = sent;
            }
        });
        cache->narFromPath(path, sink);
        out.flush();
        if (sent != size) throw Error("short NAR for '%s'", name);
        if (readLine(fd) != "ok") throw Error("cache import aborted");
        std::lock_guard guard(progress);
        copies.progress(++done, paths.size(), --running);
        verified.progress(done, paths.size());
    };
    // Each inherited socket has its own NAR parser and bounded buffering.
    // The parser names the next path when it is ready, or sends an empty line.
    // Disconnect on exceptions so the reader can abort the other streams.
    std::vector<std::future<void>> workers;
    for (size_t i = 0; i < lanes; ++i)
        workers.push_back(std::async(std::launch::async, [&, i] {
            int fd = 3 + i;
            try {
                for (std::string name; !(name = readLine(fd)).empty();) {
                    if (!infos.contains(name)) throw Error("unexpected cache path");
                    transfer(fd, name);
                }
            } catch (const std::exception & e) {
                logger->log(lvlError, e.what());
                shutdown(fd, SHUT_RDWR);
                throw;
            }
        }));
    for (auto & worker : workers) worker.get();
}
}
