/*
 * Copyright (C) 2023-2025 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <cstddef>
#include <deque>
#include <memory>
#include <utility>

#include <boost/intrusive/list.hpp>
#include <boost/intrusive/parent_from_member.hpp>

namespace ligero {
namespace util {

template <typename T>
struct default_resource_recycler {
    void operator()(T *ptr) const { *ptr = T{}; }
};

template <typename T, typename Recycler = default_resource_recycler<T>>
class resource_pool {
    static constexpr size_t realloc_count = 16;

    struct resource;
    using recycler_type = Recycler;
    using hook_type     = boost::intrusive::list_member_hook<>;
    using list_type     = boost::intrusive::list<
            resource,
            boost::intrusive::member_hook<resource, hook_type, &resource::hook>>;

    struct resource {
        hook_type hook;
        T data;
    };

    static resource *get_parent(T *p) noexcept {
        return boost::intrusive::get_parent_from_member(p, &resource::data);
    }

public:
    struct deleter {
        resource_pool *pool = nullptr;

        void operator()(T *ptr) const noexcept {
            pool->release(ptr);
        }
    };

    using ptr = std::unique_ptr<T, deleter>;

    explicit resource_pool(size_t size, recycler_type r)
        : recycler_(std::move(r)), storage_(size) {
        for (resource& node : storage_) {
            free_list_.push_front(node);
        }
    }

    explicit resource_pool(size_t size)
        : resource_pool(size, recycler_type{}) {}

    resource_pool(const resource_pool&)            = delete;
    resource_pool& operator=(const resource_pool&) = delete;

    template <typename... Args>
    void emplace(Args&&...args) {
        storage_.emplace_back(std::forward<Args>(args)...);
        free_list_.push_front(storage_.back());
    }

    T *acquire() {
        if (free_list_.empty()) {
            for (size_t i = 0; i < realloc_count; i++) {
                storage_.emplace_back();
                free_list_.push_front(storage_.back());
            }
        }

        resource& node = free_list_.front();
        free_list_.pop_front();
        occupied_list_.push_front(node);

        return &node.data;
    }

    /**
     * @brief Acquires a resource. Returns a pointer to MyType.
     */
    ptr acquire_resource() {
        return ptr(acquire(), deleter{this});
    }

    template <typename V>
    struct converting_deleter {
        resource_pool *pool = nullptr;

        void operator()(V *ptr) const noexcept {
            pool->release(static_cast<T *>(ptr));
        }
    };

    template <typename V>
    using converting_ptr = std::unique_ptr<V, converting_deleter<V>>;

    template <typename V>
    converting_ptr<V> acquire_resource_as() {
        return converting_ptr<V>(static_cast<V *>(acquire()),
                                 converting_deleter<V>{this});
    }

    /**
     * @brief Releases a resource using a pointer to MyType.
     */
    void release(T *res) {
        if (!res)
            return;

        resource *node = get_parent(res);

        auto it = occupied_list_.iterator_to(*node);
        occupied_list_.erase(it);

        recycler_(&it->data);
        free_list_.push_front(*node);
    }

    size_t free_count() const { return free_list_.size(); }
    size_t in_use_count() const { return occupied_list_.size(); }

private:
    [[no_unique_address]] recycler_type recycler_;
    // We choose to use `std::deque` instead of `std::vector`
    // as storage because it will never invalidate existing
    // reference, at the cost of an extra indirection
    std::deque<resource> storage_;
    list_type free_list_;
    list_type occupied_list_;
};

} // namespace util
} // namespace ligero
