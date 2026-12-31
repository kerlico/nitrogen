#pragma once

#include "session.hpp"
#include "tcp_stream.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

namespace kerlico::nitrogen {

// The link holds mu_ across registry updates and session transitions. A
// deadline applies to either direction. Only the listener reserves capacity,
// which remains charged until the worker finishes or hands off a bound slot.
class CandidateRegistry {
    struct Watch {
        uint64_t id;
        std::weak_ptr<InboundStream> io;
        int64_t deadline_ns;
    };

public:
    using Streams = std::vector<std::shared_ptr<InboundStream>>;

    bool reserve_listener(const std::optional<PeerIpKey>& peer) {
        if (pending_ >= kMaxPendingHandshakes) return false;
        if (peer) {
            auto& count = by_ip_[*peer];
            if (count >= kMaxPendingHandshakesPerIp) return false;
            ++count;
        }
        ++pending_;
        return true;
    }

    uint64_t watch(const std::shared_ptr<InboundStream>& io, int64_t deadline_ns) {
        const uint64_t id = ++next_id_;
        watches_.push_back({id, io, deadline_ns});
        return id;
    }

    // Move strong references to the caller so abort() runs outside mu_.
    // Pass std::nullopt during shutdown to collect every live candidate.
    Streams collect(std::optional<int64_t> now_ns) {
        Streams ready;
        std::erase_if(watches_, [&](const Watch& watch) {
            if (now_ns && *now_ns < watch.deadline_ns) return watch.io.expired();
            if (auto io = watch.io.lock()) ready.push_back(std::move(io));
            return true;
        });
        return ready;
    }

    // Called only after all workers have joined.
    void reset_listener() {
        pending_ = 0;
        by_ip_.clear();
    }

private:
    friend class CandidateGuard;

    void finish(uint64_t id, bool listener, const std::optional<PeerIpKey>& peer) {
        if (id != 0) {
            std::erase_if(watches_, [id](const Watch& watch) { return watch.id == id; });
        }
        if (!listener) return;
        if (pending_ > 0) --pending_;
        if (peer) {
            auto it = by_ip_.find(*peer);
            if (it != by_ip_.end() && --it->second == 0) by_ip_.erase(it);
        }
    }

    uint64_t next_id_{0};
    std::vector<Watch> watches_;
    size_t pending_{0};
    std::map<PeerIpKey, size_t> by_ip_;
};

// The link outlives its workers. The listener overload also owns one
// reservation, even when the stream exposes no peer address or shutdown
// prevented watch registration. Release outside the link mutex.
class CandidateGuard {
public:
    CandidateGuard(CandidateRegistry& registry, std::mutex& mutex, uint64_t id)
        : registry_(&registry), mutex_(mutex), id_(id) {}

    CandidateGuard(CandidateRegistry& registry, std::mutex& mutex, uint64_t id,
                   const std::optional<PeerIpKey>& peer)
        : registry_(&registry), mutex_(mutex), id_(id), listener_(true), peer_(peer) {}

    CandidateGuard(CandidateGuard&& other) noexcept
        : registry_(std::exchange(other.registry_, nullptr)), mutex_(other.mutex_),
          id_(other.id_), listener_(other.listener_), peer_(other.peer_) {}

    CandidateGuard(const CandidateGuard&) = delete;
    CandidateGuard& operator=(const CandidateGuard&) = delete;
    ~CandidateGuard() { release(); }

    // The acceptor already owns the reservation before it can allocate a
    // stream or a watch. After moving the guard, only the worker can release it.
    void set_watch(uint64_t id) noexcept { id_ = id; }

    void release() noexcept {
        if (auto* registry = std::exchange(registry_, nullptr)) {
            std::lock_guard lock(mutex_);
            registry->finish(id_, listener_, peer_);
        }
    }

private:
    CandidateRegistry* registry_;
    std::mutex& mutex_;
    uint64_t id_;
    bool listener_{false};
    std::optional<PeerIpKey> peer_;
};

}  // namespace kerlico::nitrogen
