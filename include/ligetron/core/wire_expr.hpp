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
#include <type_traits>

#include <ligetron/core/managed_wire.hpp>
#include <ligetron/core/wire.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

namespace ligero {
namespace core {

namespace wire_ops {
struct ops_base {};
struct leaf : ops_base {};
struct u64_constant : ops_base {};
struct add : ops_base {};
struct sub : ops_base {};
struct mul : ops_base {};
struct mulc : ops_base {};
struct shiftl : ops_base {};
} // namespace wire_ops

template <typename Op>
concept IsWireOp =
    std::derived_from<std::remove_cvref_t<Op>, wire_ops::ops_base>;

template <IsWireOp op, typename... Args>
struct wire_expr {
    constexpr wire_expr(Args... args) : args_(std::move(args)...) {}

    template <typename Context>
    [[nodiscard]]
    auto proxy_eval(Context& ctx) const {
        return std::apply(
            [&ctx](const auto&...args) { return ctx.eval(op{}, args...); },
            args_);
    }

    template <typename Context>
    [[nodiscard]]
    auto proxy_eval(Context& ctx,
                    const typename Context::wire_randomness& r,
                    util::sign sign) const {
        return std::apply(
            [&ctx, &r, sign](const auto&...args) {
                return ctx.eval(op{}, r, sign, args...);
            },
            args_);
    }

private:
    std::tuple<Args...> args_;
};

template <>
struct wire_expr<wire_ops::leaf> {
    explicit wire_expr(const managed_wire& w) : ref(w) {}

    template <typename Context>
    [[nodiscard]]
    const auto& proxy_eval(Context& ctx) const {
        return ref;
    }

    template <typename Context>
    [[nodiscard]]
    auto proxy_eval(Context& ctx,
                    const typename Context::wire_randomness& r,
                    util::sign sign) const {
        return ctx.eval(r, sign, ref);
    }

private:
    const managed_wire& ref;
};

template <>
struct wire_expr<wire_ops::u64_constant> {
    template <std::integral I>
        requires std::convertible_to<I, uint64_t>
    constexpr wire_expr(I i) : konst_(static_cast<uint64_t>(i)) {}

    template <typename Context>
    [[nodiscard]]
    auto proxy_eval(Context& ctx) const {
        auto inst = ctx.acquire_instance_wire(konst_);
        return managed_wire{std::move(inst)};
    }

    template <typename Context>
    [[nodiscard]]
    auto proxy_eval(Context& ctx,
                    const typename Context::wire_randomness& r,
                    util::sign sign) const {
        auto inst = managed_wire{ctx.acquire_instance_wire(konst_)};

        auto [t, v] = ctx.eval(r, sign, inst);
        return std::make_pair(t, std::move(v));
    }

    uint64_t data() const { return konst_; }

private:
    uint64_t konst_;
};

namespace wire_literals {

constexpr auto operator""_wire(unsigned long long val) {
    // Return your literal expression wrapper
    return wire_expr<wire_ops::u64_constant>(static_cast<uint64_t>(val));
}

} // namespace wire_literals

template <typename T>
struct is_wire_expr : std::false_type {};

template <IsWireOp op, typename... Args>
struct is_wire_expr<wire_expr<op, Args...>> : std::true_type {};

template <typename T>
concept IsWireExpr = is_wire_expr<std::remove_cvref_t<T>>::value;

template <typename T>
concept WireConstantLike =
    std::integral<T> &&
    std::constructible_from<wire_expr<wire_ops::u64_constant>, T>;

template <typename T>
concept WireLeafLike = std::constructible_from<wire_expr<wire_ops::leaf>, T>;

template <typename T>
concept WireExprLike = IsWireExpr<T> || WireLeafLike<T> || WireConstantLike<T>;

template <typename T>
concept NonConstWireExprLike =
    !WireConstantLike<T> && (IsWireExpr<T> || WireLeafLike<T>);

template <WireExprLike T>
constexpr decltype(auto) as_expr(T&& x) {
    if constexpr (IsWireExpr<T>) {
        return std::forward<T>(x);
    } else if constexpr (WireConstantLike<T>) {
        return wire_expr<wire_ops::u64_constant>(std::forward<T>(x));
    } else if constexpr (WireLeafLike<T>) {
        return wire_expr<wire_ops::leaf>{std::forward<T>(x)};
    } else {
        static_assert(false, "Invalid wire expr");
    }
}

template <typename T>
using wire_expr_arg_t =
    std::remove_cvref_t<decltype(as_expr(std::declval<T>()))>;

template <WireExprLike L, WireExprLike R>
auto operator+(L&& l, R&& r)
    -> wire_expr<wire_ops::add, wire_expr_arg_t<L>, wire_expr_arg_t<R>> {
    return {as_expr(std::forward<L>(l)), as_expr(std::forward<R>(r))};
}

template <WireExprLike L, WireExprLike R>
auto operator-(L&& l, R&& r)
    -> wire_expr<wire_ops::sub, wire_expr_arg_t<L>, wire_expr_arg_t<R>> {
    return {as_expr(std::forward<L>(l)), as_expr(std::forward<R>(r))};
}

template <NonConstWireExprLike L, WireConstantLike R>
auto operator*(L&& l, R&& r)
    -> wire_expr<wire_ops::mulc, wire_expr_arg_t<L>, wire_expr_arg_t<R>> {
    return {as_expr(std::forward<L>(l)), as_expr(std::forward<R>(r))};
}

template <WireConstantLike L, NonConstWireExprLike R>
auto operator*(L&& l, R&& r)
    -> wire_expr<wire_ops::mulc, wire_expr_arg_t<R>, wire_expr_arg_t<L>> {
    // Standardize by storing the expression first, then the constant
    return {as_expr(std::forward<R>(r)), as_expr(std::forward<L>(l))};
}

template <NonConstWireExprLike L, NonConstWireExprLike R>
auto operator*(L&& l, R&& r)
    -> wire_expr<wire_ops::mul, wire_expr_arg_t<L>, wire_expr_arg_t<R>> {
    return {as_expr(std::forward<L>(l)), as_expr(std::forward<R>(r))};
}

template <WireExprLike L>
auto operator<<(L&& l, uint32_t shift)
    -> wire_expr<wire_ops::shiftl, wire_expr_arg_t<L>, uint32_t> {
    return {as_expr(std::forward<L>(l)), shift};
}

template <WireExprLike Expr>
auto operator~(Expr&& e) {
    return wire_expr<wire_ops::u64_constant>(1u) -
           as_expr(std::forward<Expr>(e));
}

template <WireExprLike L, WireExprLike R>
auto operator&(L&& l, R&& r) {
    return as_expr(std::forward<L>(l)) * as_expr(std::forward<R>(r));
}

template <WireExprLike L, WireExprLike R>
auto operator|(L&& l, R&& r) {
    auto a = as_expr(std::forward<L>(l));
    auto b = as_expr(std::forward<R>(r));
    return (a + b) - (a * b);
}

template <WireExprLike L, WireExprLike R>
auto operator^(L&& l, R&& r) {
    auto a = as_expr(std::forward<L>(l));
    auto b = as_expr(std::forward<R>(r));
    return (a + b) - (2 * a * b);
}

} // namespace core
} // namespace ligero
