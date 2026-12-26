#include <nix/main/shared.hh>
#include <nix/store/build-result.hh>
#include <nix/store/daemon.hh>
#include <nix/store/derivations.hh>
#include <nix/store/globals.hh>
#include <nix/store/local-store.hh>
#include <nix/util/finally.hh>
#include <nix/util/processes.hh>
#include <nix/util/logging.hh>

#include <nlohmann/json.hpp>
#include <fcntl.h>
#include <iostream>
#include <sstream>
#include <limits>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cache.hh"
#include "fetch.hh"

namespace {
using namespace nix;
namespace fs = std::filesystem;

// A session never holds this across a coordinator request. Rotation takes
// LOCK_EX on the same inode while it installs a view.
struct Writer {
    AutoCloseFD fd;
    explicit Writer(const fs::path & state)
        : fd(open((state / "client.lock").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600))
    {
        if (!fd || flock(fd.get(), LOCK_SH) < 0)
            throw SysError("locking the Pasiv client store");
    }
    void lock(int operation)
    {
        if (flock(fd.get(), operation) < 0)
            throw SysError("locking the Pasiv client store");
    }
};

// A sync sends children before parents. Keep the validation store and
// libnix derivation hash memoization alive for the entire input closure.
void importDerivations(const std::string & root)
{
    auto store = openStore(root);
    std::string line;
    while (std::getline(std::cin, line)) {
        auto input = nlohmann::json::parse(line);
        auto path = store->parseStorePath(input.at("Path").get<std::string>());
        auto drv = Derivation::parseJsonAndValidate(*store, input.at("Drv"));
        if (computeStorePath(*store, drv) != path)
            throw Error("derivation identity mismatch");
        if (store->writeDerivation(drv) != path)
            throw Error("unexpected derivation path");
        nlohmann::json plan = drv;
        for (auto & [name, output] : drv.outputsAndOptPaths(*store))
            if (output.second)
                plan["outputs"][name]["path"] = std::string(output.second->to_string());
        std::cout << plan.dump() << std::endl;
    }
}

// Keep libnix initialized across publications. Release the last SQLite
// connection before acknowledging each batch so the snapshot includes
// the transaction and the next request can use a restored working copy.
void registerBatches(const std::string & root)
{
    std::string length;
    while (std::getline(std::cin, length)) {
        auto n = std::stoull(length);
        std::string bytes(n, '\0');
        if (!std::cin.read(bytes.data(), n))
            throw Error("incomplete registration batch");
        {
            auto store = openStore(root);
            ValidPathInfos infos;
            std::istringstream input(std::move(bytes));
            while (auto info = decodeValidPathInfo(*store, input))
                infos.emplace(info->path, *info);
            dynamic_cast<LocalStore &>(*store).registerValidPaths(infos);
        }
        std::cout << "ok" << std::endl;
    }
}

// Collects paths that the coordinator evicts. A path can exist as a local
// copy, as an immutable object of the shared volume or both. Delete only the
// copy. The coordinator owns the rest.
class RotationStore final : public LocalStore {
public:
    explicit RotationStore(ref<const LocalStoreConfig> cfg)
        : Store(*cfg), LocalFSStore(*cfg), LocalStore(cfg) {}
    void deleteStorePath(const fs::path & path, uint64_t & bytesFreed, bool isKnownPath) override
    {
        // Only the shared objects have inode numbers above 32 bits.
        struct stat st;
        if (lstat(path.c_str(), &st) == 0 && st.st_ino > std::numeric_limits<uint32_t>::max()) return;
        LocalStore::deleteStorePath(path, bytesFreed, isKnownPath);
    }
};

void retain(ref<const LocalStoreConfig> cfg, bool deleteReferrers)
{
    auto store = make_ref<RotationStore>(cfg);
    store->init();
    GCOptions::SpecificPaths candidates{.deleteReferrers = deleteReferrers};
    std::string line;
    while (std::getline(std::cin, line)) {
        auto path = store->parseStorePath(line);
        if (store->isValidPath(path)) candidates.paths.insert(path);
    }
    GCOptions options;
    options.pathsToDelete = candidates;
    GCResults results;
    store->collectGarbage(options, results);
    store->clearPathInfoCache();
    for (auto & path : candidates.paths)
        if (store->isValidPath(path)) std::cout << store->printStorePath(path) << '\n';
}

class PasivStore final : public LocalStore {
    const fs::path state, helper;
    Writer * writer = nullptr;

    // Lets addTempRoot give up the lock for a request.
    struct Writing {
        PasivStore & store;
        Writer lock;
        explicit Writing(PasivStore & store) : store(store), lock(store.state) { store.writer = &lock; }
        ~Writing() { store.writer = nullptr; }
    };

    void request(const char * op, const StorePath & path, Strings args = {})
    {
        // Only the coordinator can generate activity frames. Worker stderr
        // is always a plain Status string, even when it looks like Nix JSON.
        Activity root(*logger, actRealise);
        std::map<ActivityId, Activity> transfers;
        std::optional<Activity> builds;
        std::map<std::string, Activity> building;
        uint64_t completed = 0, expected = 0, failed = 0;
        auto progress = [&] {
            auto total = std::max<uint64_t>(expected, completed + failed + building.size());
            builds->progress(completed, total, building.size(), failed);
        };
        std::string pending, tail;
        auto emit = [&](std::string line) {
            if (line.empty()) return;
            if (verbosity >= lvlNotice) logger->log(lvlNotice, line);
            tail += line + "\n";
            if (tail.size() > 8192) tail.erase(0, tail.size() - 8192);
        };
        auto event = [&](std::string_view line) {
            auto msg = nlohmann::json::parse(line);
            if (!builds && (msg.contains("ExpectedBuilds") || msg.contains("Build")))
                builds.emplace(*logger, actBuilds, Logger::Fields{}, root.id);
            if (msg.contains("ExpectedBuilds")) {
                expected = msg.at("ExpectedBuilds").get<uint64_t>();
                progress();
            } else if (msg.contains("Activity")) {
                auto & activity = msg.at("Activity");
                handleJSONLogMessage(activity, root, transfers, "Pasiv cache", true);
            } else if (msg.contains("Build")) {
                auto drv = msg.at("Build").get<std::string>();
                building.try_emplace(drv, *logger, lvlInfo, actBuild, "building '" + drv + "'",
                    Logger::Fields{drv, "Pasiv", uint64_t(1), uint64_t(1)}, builds->id);
                progress();
            } else if (msg.contains("Built") || msg.contains("Failed")) {
                if (building.empty() || !building.erase(msg.value("Finished", building.begin()->first)))
                    throw Error("unmatched Pasiv build completion");
                if (msg.contains("Failed")) {
                    ++failed;
                    emit(msg.at("Status").get<std::string>());
                } else
                    ++completed;
                progress();
            } else {
                emit(msg.at("Status").get<std::string>());
            }
        };
        LambdaSink output([&](std::string_view chunk) {
            pending.append(chunk);
            size_t begin = 0;
            for (;;) {
                auto end = pending.find('\n', begin);
                if (end == std::string::npos) break;
                event(std::string_view(pending).substr(begin, end - begin));
                begin = end + 1;
            }
            pending.erase(0, begin);
            if (pending.size() > 8 * 1024 * 1024) throw Error("oversized Pasiv progress event");
        });
        try {
            args.push_front(printStorePath(path));
            args.push_front(op);
            runProgram2({.program = helper, .lookupPath = false, .args = args,
                         .standardOut = &output});
            if (!pending.empty()) throw Error("truncated Pasiv progress event");
        } catch (const ExecError &) {
            if (!building.empty()) {
                failed += building.size();
                building.clear();
                progress();
            }
            if (tail.empty()) throw;
            if (verbosity >= lvlNotice)
                throw Error("Pasiv %s failed for %s", op, printStorePath(path));
            throw Error("Pasiv %s failed for %s\n%s", op, printStorePath(path), tail);
        }
        // Another request may have published some of the planned outputs.
        if (builds && expected > completed + failed) builds->progress(completed, completed + failed, 0, failed);
        // The helper installs the publication and registers paths via a
        // different database connection. In particular, discard misses.
        clearPathInfoCache();
    }

    BuildResult realise(const StorePath & drv, const OutputsSpec & wanted)
    {
        addTempRoot(drv);
        ensurePath(drv);
        auto outputs = queryDerivationOutputMap(drv);
        if (auto names = std::get_if<OutputsSpec::Names>(&wanted.raw))
            for (const auto & name : *names)
                if (!outputs.contains(name))
                    throw Error("unknown output '%s' of %s", name, printStorePath(drv));

        BuildResult::Success result{BuildResult::Success::AlreadyValid, {}};
        for (auto & [name, path] : outputs) {
            if (!wanted.contains(name))
                continue;
            addTempRoot(path);
            if (!isValidPath(path) && result.status == BuildResult::Success::AlreadyValid) {
                Strings missing;
                for (auto & [key, output] : outputs)
                    if (wanted.contains(key) && !isValidPath(output))
                        missing.push_back(printStorePath(output));
                request("realise", drv, missing);
                result.status = BuildResult::Success::Built;
            }
            if (!isValidPath(path))
                throw Error("coordinator did not publish %s", printStorePath(path));
            result.builtOutputs.emplace(name, UnkeyedRealisation{path, {}});
        }
        return BuildResult{.inner = std::move(result)};
    }

    BuildResult build(const DerivedPath & path)
    {
        if (auto opaque = std::get_if<DerivedPath::Opaque>(&path.raw())) {
            ensurePath(opaque->path);
            return BuildResult{.inner = BuildResult::Success{BuildResult::Success::AlreadyValid, {}}};
        }
        auto & built = std::get<DerivedPath::Built>(path.raw());
        auto drv = std::get_if<SingleDerivedPath::Opaque>(&built.drvPath->raw());
        if (!drv)
            throw Error("Pasiv does not support dynamic derivations");
        return realise(drv->path, built.outputs);
    }

public:
    PasivStore(ref<const LocalStoreConfig> cfg, fs::path state, fs::path helper)
        : Store(*cfg), LocalFSStore(*cfg), LocalStore(cfg), state(state), helper(helper)
    {}

    // A proposed eviction unregisters paths while their files are still there.
    // Nix couldn't replace those files, so take the path back. Nix always adds
    // the root before it checks whether a path exists.
    void addTempRoot(const StorePath & path) override
    {
        LocalStore::addTempRoot(path);
        if (isValidPath(path) || !pathExists(toRealPath(path)))
            return;
        if (writer) writer->lock(LOCK_UN);
        Finally relock([&] { if (writer) writer->lock(LOCK_SH); });
        request("refresh", path);
    }

    StorePath addToStoreFromDump(Source & source, std::string_view name,
        FileSerialisationMethod method, ContentAddressMethod hashMethod, HashAlgorithm algo,
        const StorePathSet & refs, RepairFlag repair) override
    {
        Writing writing(*this);
        return LocalStore::addToStoreFromDump(source, name, method, hashMethod, algo, refs, repair);
    }

    void addToStore(const ValidPathInfo & info, Source & source, RepairFlag repair, CheckSigsFlag sigs) override
    {
        Writing writing(*this);
        LocalStore::addToStore(info, source, repair, sigs);
    }

    void registerValidPaths(const ValidPathInfos & infos) override
    {
        LocalStore::registerValidPaths(infos);
        for (auto & [path, info] : infos) {
            // Do not put unsupported imports in the shared upload queue.
            using Method = ContentAddressMethod::Raw;
            if (!info.ca || info.ca->hash.algo != HashAlgorithm::SHA256
                || (info.ca->method.raw != Method::Text && info.ca->method.raw != Method::Flat
                    && info.ca->method.raw != Method::NixArchive))
                continue;
            // Atomic, idempotent queue entry. The uploader reads the basename.
            auto marker = state / "queue" / std::string(path.to_string());
            AutoCloseFD fd(open(marker.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600));
            if (!fd)
                throw SysError("queuing a Pasiv store addition");
        }
    }

    void ensurePath(const StorePath & path) override
    {
        if (!isValidPath(path)) {
            request("refresh", path);
            if (!isValidPath(path))
                throw InvalidPath("path '%s' is unavailable in the Pasiv store", printStorePath(path));
        }
    }

    MissingPaths queryMissing(const std::vector<DerivedPath> & targets) override
    {
        // Only the coordinator knows which dependencies will be substituted.
        // Report the requested jobs instead of predicting a local bootstrap.
        MissingPaths missing;
        for (auto & target : targets) {
            if (auto opaque = std::get_if<DerivedPath::Opaque>(&target.raw())) {
                if (!isValidPath(opaque->path)) missing.unknown.insert(opaque->path);
                continue;
            }
            auto & built = std::get<DerivedPath::Built>(target.raw());
            auto drv = std::get_if<SingleDerivedPath::Opaque>(&built.drvPath->raw());
            if (!drv || !isValidPath(drv->path)) return LocalStore::queryMissing(targets);
            for (auto & [name, path] : queryDerivationOutputMap(drv->path))
                if (built.outputs.contains(name) && !isValidPath(path))
                    missing.willBuild.insert(drv->path);
        }
        return missing;
    }

    void buildPaths(const std::vector<DerivedPath> & paths, BuildMode mode, std::shared_ptr<Store>) override
    {
        if (mode != bmNormal)
            throw Error("Pasiv supports normal builds only");
        for (const auto & path : paths)
            build(path).tryThrowBuildError();
    }

    std::vector<KeyedBuildResult> buildPathsWithResults(const std::vector<DerivedPath> & paths,
        BuildMode mode, std::shared_ptr<Store>) override
    {
        if (mode != bmNormal)
            throw Error("Pasiv supports normal builds only");
        std::vector<KeyedBuildResult> results;
        for (const auto & path : paths) {
            try {
                results.emplace_back(build(path), path);
            } catch (const Error & e) {
                results.emplace_back(BuildResult{.inner = BuildError(BuildError::MiscFailure, "%s", e.what())}, path);
            }
        }
        return results;
    }

    BuildResult buildDerivation(const StorePath & path, const BasicDerivation & drv, BuildMode mode) override
    {
        // processConnection rejects untrusted input-addressed inline builds
        // and materialises a canonical .drv for content-addressed requests.
        if (mode != bmNormal || !drv.type().isCA())
            throw Error("unsupported inline Pasiv build");
        return realise(path, OutputsSpec::All{});
    }

    void collectGarbage(const GCOptions & options, GCResults & results) override
    {
        if (options.action != GCAction::gcDeleteDead || options.ignoreLiveness
            || !std::holds_alternative<GCOptions::WholeStore>(options.pathsToDelete)
            || options.maxFreed != std::numeric_limits<uint64_t>::max())
            throw Error("Pasiv only supports collecting dead local paths");
        // A client cannot evict other clients' paths or report physical
        // bytes freed while the coordinator is still waiting for peers.
        auto output = runProgram(helper.string(), false, {"prune"});
        std::istringstream paths(output);
        std::string path;
        while (std::getline(paths, path))
            results.paths.insert(printStorePath(parseStorePath(path)));
        clearPathInfoCache();
    }
    void optimiseStore() override { throw Error("Pasiv optimisation is disabled"); }
    void repairPath(const StorePath &) override { throw Error("Pasiv repair is disabled"); }
    bool verifyStore(bool, RepairFlag) override { throw Error("Pasiv verification is disabled"); }
};
}

int main(int argc, char ** argv)
{
    if (argc != 3 && !(argc >= 4 && std::string_view(argv[1]) == "--cache"))
        return 2;
    try {
        nix::initNix();
        if (argc == 3 && std::string_view(argv[1]) == "--fetch-cache") { cacheSource(argv[2]); return 0; }
        if (argc >= 4) { streamCache(argv[2], argv + 3); return 0; }
        if (std::string_view(argv[1]) == "--register") { registerBatches(argv[2]); return 0; }
        if (std::string_view(argv[1]) == "--import-drvs") { importDerivations(argv[2]); return 0; }
        auto cfg = nix::make_ref<nix::LocalStoreConfig>(nix::StoreConfig::Params{});
        // Publications can arrive asynchronously from another process.
        cfg->pathInfoCacheSize = 0;
        if (std::string_view(argv[1]) == "--retain") { retain(cfg, false); return 0; }
        if (std::string_view(argv[1]) == "--retire") { retain(cfg, true); return 0; }
        auto store = nix::make_ref<PasivStore>(cfg, argv[1], argv[2]);
        store->init();
        nix::daemon::processConnection(store, nix::FdSource(STDIN_FILENO), nix::FdSink(STDOUT_FILENO),
            nix::NotTrusted, nix::daemon::NotRecursive);
    } catch (const std::exception & e) {
        std::cerr << "pasiv-nix session: " << e.what() << '\n';
        return 1;
    }
}
