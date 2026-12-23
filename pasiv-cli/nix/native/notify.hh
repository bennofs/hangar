#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace nix::fetchers {

// Never forward a raw URL, token or arbitrary input attributes. The daemon
// relays these hints asynchronously. A full or absent socket drops the hint.
static void notifyPasiv(const Input & input) noexcept
{
    try {
        const auto & attrs = input.attrs;
        auto type = input.getType();
        nlohmann::json hint = {{"type", type}};
        if (type == "github" || type == "gitlab" || type == "sourcehut") {
            hint["owner"] = getStrAttr(attrs, "owner");
            hint["repo"] = getStrAttr(attrs, "repo");
            hint["host"] = maybeGetStrAttr(attrs, "host").value_or("");
            hint["rev"] = getStrAttr(attrs, "rev");
        } else {
            auto url = parseURL(getStrAttr(attrs, "url"));
            if (!url.authority || url.authority->host.empty() || url.scheme == "file")
                return;
            url.authority->user.reset();
            url.authority->password.reset();
            url.query.clear();
            url.fragment.clear();
            hint["url"] = url.to_string();
            if (type == "git" || type == "hg")
                hint["rev"] = getStrAttr(attrs, "rev");
        }
        hint["narHash"] = maybeGetStrAttr(attrs, "narHash").value_or("");
        auto data = hint.dump();
        if (data.size() > 1024)
            return;
        sockaddr_un addr{AF_UNIX, "/nix/var/nix/daemon-socket/pasiv-fetch"};
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd >= 0) {
            (void) sendto(fd, data.data(), data.size(), MSG_DONTWAIT | MSG_NOSIGNAL,
                reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
            close(fd);
        }
    } catch (...) {
        // Cache hints must not change the result of an evaluation.
    }
}

}
