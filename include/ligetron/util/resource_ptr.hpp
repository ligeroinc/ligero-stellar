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

#include <concepts>
#include <cstddef>
#include <functional>
#include <memory>
#include <utility>

namespace ligero {
namespace util {

/**
 * @brief A type-erased, drop-in replacement for std::unique_ptr.
 *
 * This class provides an API identical to std::unique_ptr, but
 * stores its deleter using std::function for type-erasure.
 *
 * This allows resource_ptr instances with different deleters (e.g.,
 * one from the heap, one from a pool) to have the *exact same type*
 * (e.g., util::resource_ptr<MyClass>).
 *
 * This is achieved by composition: it holds an instance of
 * std::unique_ptr<T, std::function<void(T*)>> as a private member.
 *
 * Note: This implementation is for single objects (T) and does
 * not provide the array specialization (T[]).
 */
template <typename T>
class resource_ptr {
public:
    // --- Type Aliases (matching std::unique_ptr) ---
    using pointer      = T *;
    using element_type = T;
    using deleter_type = std::function<void(T *)>;

    struct noop_deleter {
        void operator()(T *) noexcept {}
    };

private:
    // The wrapped implementation
    std::unique_ptr<T, deleter_type> impl_;

public:
    // --- Constructors ---

    /**
     * @brief Constructs an empty resource_ptr.
     */
    constexpr resource_ptr() noexcept : impl_(nullptr, noop_deleter()) {}

    /**
     * @brief Constructs an empty resource_ptr from nullptr.
     */
    constexpr resource_ptr(std::nullptr_t) noexcept : resource_ptr() {}

    /**
     * @brief Constructs from a raw pointer, using std::default_delete.
     */
    explicit resource_ptr(pointer p) noexcept
        : impl_(p, std::default_delete<T>()) {}

    /**
     * @brief Constructs from a raw pointer and a custom deleter.
     * This is the primary type-erasing constructor.
     */
    template <typename Deleter>
    resource_ptr(pointer p, Deleter&& d) noexcept
        : impl_(p, std::forward<Deleter>(d)) {}

    resource_ptr(const resource_ptr&)            = delete;
    resource_ptr& operator=(const resource_ptr&) = delete;

    /**
     * @brief Move constructor (default).
     */
    resource_ptr(resource_ptr&& other) noexcept = default;

    /**
     * @brief Converting move constructor (for derived-to-base).
     */
    template <typename U>
        requires std::convertible_to<U *, pointer>
    resource_ptr(resource_ptr<U>&& other) noexcept
        : impl_(other.release(),
                [del = std::move(other.get_deleter())](pointer p) {
                    del(static_cast<U *>(p));
                }) {}

    /**
     * @brief Interoperability: Move-construct from a std::unique_ptr.
     */
    template <typename U, typename D>
        requires std::convertible_to<U *, pointer>
    resource_ptr(std::unique_ptr<U, D>&& other) noexcept
        : impl_(other.release(), std::move(other.get_deleter())) {}

    // --- Destructor ---
    ~resource_ptr() = default;

    // --- Assignment Operators ---

    /**
     * @brief Move assignment (default).
     */
    resource_ptr& operator=(resource_ptr&& other) noexcept = default;

    /**
     * @brief Converting move assignment (for derived-to-base).
     */
    template <typename U>
        requires std::convertible_to<U *, pointer>
    resource_ptr& operator=(resource_ptr<U>&& other) noexcept {
        impl_.reset(other.release());
        impl_.get_deleter() = [del = std::move(other.get_deleter())](
                                  pointer p) { del(static_cast<U *>(p)); };
        return *this;
    }

    /**
     * @brief Interoperability: Move-assign from a std::unique_ptr.
     */
    template <typename U, typename D>
        requires std::convertible_to<U *, pointer>
    resource_ptr& operator=(std::unique_ptr<U, D>&& other) noexcept {
        impl_.reset(other.release());
        impl_.get_deleter() = [del = std::move(other.get_deleter())](
                                  pointer p) { del(static_cast<U *>(p)); };
        return *this;
    }

    /**
     * @brief Nullptr assignment.
     */
    resource_ptr& operator=(std::nullptr_t) noexcept {
        impl_.reset();
        return *this;
    }

    // --- Modifiers ---

    /**
     * @brief Releases ownership of the managed pointer.
     */
    pointer release() noexcept { return impl_.release(); }

    /**
     * @brief Replaces the managed object with a new one
     */
    void reset(pointer p = pointer()) noexcept { impl_.reset(p); }

    /**
     * @brief Swaps the managed object with another resource_ptr.
     */
    void swap(resource_ptr& other) noexcept { impl_.swap(other.impl_); }

    std::shared_ptr<T> into_shared() && {
        return std::shared_ptr<T>{std::move(impl_)};
    }

    std::shared_ptr<T> into_shared() const& = delete;

    // --- Observers ---

    /**
     * @brief Returns the stored pointer.
     */
    pointer get() const noexcept { return impl_.get(); }

    /**
     * @brief Returns a reference to the stored deleter.
     */
    deleter_type& get_deleter() noexcept { return impl_.get_deleter(); }

    /**
     * @brief Returns a const reference to the stored deleter.
     */
    const deleter_type& get_deleter() const noexcept {
        return impl_.get_deleter();
    }

    /**
     * @brief Checks if the stored pointer is not null.
     */
    explicit operator bool() const noexcept { return static_cast<bool>(impl_); }

    // --- Dereferencing ---

    /**
     * @brief Dereferences the stored pointer.
     */
    std::add_lvalue_reference_t<T> operator*() const { return *impl_; }

    /**
     * @brief Dereferences the stored pointer for member access.
     */
    pointer operator->() const noexcept { return impl_.operator->(); }

    // --- Friend template for converting move constructor ---
    template <typename U> friend class resource_ptr;
};

// --- Non-Member Factory Function ---

/**
 * @brief Factory function for util::resource_ptr.
 *
 * Creates a new object on the heap and returns a util::resource_ptr
 * that manages it using the default (heap) deleter.
 */
template <typename T, typename... Args>
std::enable_if_t<!std::is_array_v<T>, resource_ptr<T>>
make_resource(Args&&...args) {
    // We create a new object and pass it to the resource_ptr's
    // constructor that takes a raw pointer.
    return resource_ptr<T>(new T(std::forward<Args>(args)...));
}

// --- Non-Member Comparison Operators ---

template <typename T, typename U>
bool operator==(const resource_ptr<T>& x, const resource_ptr<U>& y) {
    return x.get() == y.get();
}

template <typename T, typename U>
bool operator!=(const resource_ptr<T>& x, const resource_ptr<U>& y) {
    return x.get() != y.get();
}

// --- Comparisons with nullptr ---

template <typename T>
bool operator==(const resource_ptr<T>& x, std::nullptr_t) noexcept {
    return !x;
}

template <typename T>
bool operator==(std::nullptr_t, const resource_ptr<T>& x) noexcept {
    return !x;
}

template <typename T>
bool operator!=(const resource_ptr<T>& x, std::nullptr_t) noexcept {
    return static_cast<bool>(x);
}

template <typename T>
bool operator!=(std::nullptr_t, const resource_ptr<T>& x) noexcept {
    return static_cast<bool>(x);
}

// --- Non-Member Swap ---

template <typename T>
void swap(resource_ptr<T>& x, resource_ptr<T>& y) noexcept {
    x.swap(y);
}

} // namespace util
} // namespace ligero
