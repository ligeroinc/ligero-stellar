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

#include <iostream>
#include <stdexcept>
#include <utility>

#include <ligetron/core/managed_wire.hpp>
#include <ligetron/core/quadratic_relation.hpp>
#include <ligetron/core/unpacked_wire.hpp>
#include <ligetron/core/wire.hpp>
#include <ligetron/core/wire_expr.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

namespace ligero::core {

template <typename Inst>
concept IsInstance = requires(Inst& inst) {
    typename Inst::value_type;
    { inst.val() } -> std::convertible_to<typename Inst::value_type&>;
    { inst.reset() };
};

template <typename Wit>
concept IsWitness = requires(Wit& wit) {
    typename Wit::value_type;

    { wit.val() } -> std::convertible_to<typename Wit::value_type&>;
    // { wit.rand() } -> std::convertible_to<typename Wit::randomness_type>;
    { wit.reset() };
};

template <typename Policy>
concept WirePolicy = requires(Policy& p) {
    requires IsInstance<typename Policy::instance_type>;
    requires IsWitness<typename Policy::witness_type>;
    { p.message_size() } -> std::convertible_to<size_t>;
    { p.padded_message_size() } -> std::convertible_to<size_t>;
    { p.codeword_size() } -> std::convertible_to<size_t>;
};

template <WirePolicy WP>
class wire_manager {
public:
    using wire_policy = WP;

    struct instance_wire;
    struct witness_wire;

    using wire_value      = typename wire_policy::value_type;
    using wire_randomness = typename wire_policy::randomness_type;
    using instance_type   = typename wire_policy::instance_type;
    using witness_type    = typename wire_policy::witness_type;

    using witness_ptr = typename wire_policy::witness_ptr;

    using quadratic_type = quadratic_relation<witness_type, witness_ptr>;
    using relation_member_type = relation_member<witness_type, witness_ptr>;

    struct instance_wire final : wire {
        wire_family type() const noexcept override {
            return wire_family::Instance;
        }

        std::string to_string() const override { return data_.to_string(); }

        void set_u32(uint32_t v) override { data_ = v; }
        void set_u64(uint64_t v) override { data_ = v; }

        uint32_t get_u32() const override { return data_.get_u32(); }
        uint64_t get_u64() const override { return data_.get_u64(); }

        instance_type& data() { return data_; }
        const instance_type& data() const { return data_; }

        void reset() { data_.reset(); }

    private:
        instance_type data_;
    };

    struct witness_wire final : wire {
        witness_wire() : data_(nullptr), rel_() {}

        wire_family type() const noexcept override {
            return wire_family::Witness;
        }

        std::string to_string() const override { return data_->to_string(); }

        void set_u32(uint32_t v) override { *data_ = v; }
        void set_u64(uint64_t v) override { *data_ = v; }
        uint32_t get_u32() const override { return data_->get_u32(); }
        uint64_t get_u64() const override { return data_->get_u64(); }

        witness_type& data() { return *data_; }
        const witness_type& data() const { return *data_; }

        auto& resource() { return data_; }
        const auto& resource() const { return data_; }

        auto& relation() { return rel_; }
        const auto& relation() const { return rel_; }

        void reset() {
            data_.reset();
            rel_.reset();
        }

    protected:
        witness_ptr data_;
        relation_member_type rel_;
    };

    struct value_recycler {
        void operator()(wire_value *value) const { value->set_zero(); }
    };

    struct instance_wire_recycler {
        wire_manager *manager;

        void operator()(instance_wire *wire) const {
            manager->retire_instance(wire);
        }
    };

    struct witness_wire_recycler {
        wire_manager *manager;

        void operator()(witness_wire *wire) const {
            manager->retire_witness(wire);
        }
    };

    struct quadratic_recycler {
        void operator()(quadratic_type *relation) const {
            relation->reset();
        }
    };

    using value_pool_type = util::resource_pool<wire_value, value_recycler>;
    using instance_wire_pool_type =
        util::resource_pool<instance_wire, instance_wire_recycler>;
    using witness_wire_pool_type =
        util::resource_pool<witness_wire, witness_wire_recycler>;
    using quadratic_pool_type =
        util::resource_pool<quadratic_type, quadratic_recycler>;

    using value_ptr = typename value_pool_type::ptr;
    using instance_wire_ptr = typename instance_wire_pool_type::ptr;
    using witness_wire_ptr = typename witness_wire_pool_type::ptr;

    // Number of elements we want to pre-populate the resource pool
    static constexpr size_t default_pool_size = 1024;

public:
    template <typename... Args>
    wire_manager(Args&&...args)
        : policy_(std::forward<Args>(args)...),
          val_pool_(default_pool_size),
          inst_wire_pool_(default_pool_size, instance_wire_recycler{this}),
          wit_wire_pool_(default_pool_size, witness_wire_recycler{this}),
          quadratic_pool_(default_pool_size) {}

    ~wire_manager() { finalize(); }

    wire_policy& policy() { return policy_; }
    const wire_policy& policy() const { return policy_; }

    managed_wire acquire_wire(wire_family type = wire_family::Witness) {
        switch (type) {
        case wire_family::Instance:
            return managed_wire{acquire_instance_wire()};
        case wire_family::Witness:
            return managed_wire{acquire_witness_wire()};
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    instance_wire_ptr acquire_instance_wire() {
        return inst_wire_pool_.acquire_resource();
    }

    template <typename T>
        requires std::is_assignable_v<wire_value&, T>
    instance_wire_ptr acquire_instance_wire(T&& v) {
        auto inst          = inst_wire_pool_.acquire_resource();
        inst->data().val() = std::forward<T>(v);
        return inst;
    }

    witness_wire_ptr acquire_witness_wire() {
        auto wit        = wit_wire_pool_.acquire_resource();
        wit->resource() = policy_.acquire_witness();
        return wit;
    }

    template <typename T>
        requires std::is_assignable_v<wire_value, T>
    witness_wire_ptr acquire_witness_wire(T&& v) {
        auto wit          = wit_wire_pool_.acquire_resource();
        wit->resource()   = policy_.acquire_witness();
        wit->data().val() = std::forward<T>(v);
        return wit;
    }

    const wire_value& get_value(const managed_wire& w) const {
        switch (w.type()) {
        case wire_family::Instance:
            return static_cast<instance_wire&>(*w.data()).data().val();
        case wire_family::Witness:
            return static_cast<witness_wire&>(*w.data()).data().val();
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    template <typename T>
        requires std::is_assignable_v<wire_value, T>
    void set_value(managed_wire& w, T&& v) const {
        switch (w.type()) {
        case wire_family::Instance:
            static_cast<instance_wire&>(*w.data()).data().val() =
                std::forward<T>(v);
            break;
        case wire_family::Witness:
            static_cast<witness_wire&>(*w.data()).data().val() =
                std::forward<T>(v);
            break;
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    managed_wire clone(const managed_wire& w) {
        switch (w.type()) {
        case wire_family::Instance: {
            return managed_wire{clone(*static_cast<instance_wire *>(w.get()))};
        }
        case wire_family::Witness: {
            return managed_wire{clone(*static_cast<witness_wire *>(w.get()))};
        }
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    void assert_equal(const managed_wire& x, const managed_wire& y) {
        auto r = policy_.derive_linear_randomness();
        apply_randomness(x, *r, util::sign::positive());
        apply_randomness(y, *r, util::sign::negative());
    }

    template <typename T>
        requires std::is_assignable_v<wire_value&, T>
    void assert_const(const managed_wire& w, const T& v) {
        switch (w.type()) {
        case wire_family::Instance: {
            auto& iw = *static_cast<instance_wire *>(w.get());
            if (iw.data().val() != wire_value{v}) {
                throw std::runtime_error("assert constant failed for instance");
            }
            return;
        }
        case wire_family::Witness: {
            auto kw  = acquire_instance_wire(v);
            auto& ww = *static_cast<witness_wire *>(w.get());

            assert(ww.data().val() == wire_value{v});

            auto r = policy_.derive_linear_randomness();
            policy_.apply_randomness(ww.data(), *r, util::sign::positive());
            policy_.apply_randomness(kw->data(), *r, util::sign::negative());
            return;
        }
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    void enroll_quadratic(witness_wire& ww,
                          quadratic_type *rel,
                          size_t pos) {
        // This wire already belongs to some quadratic relation,
        // we need to clone a new one and retire it immediately
        if (ww.relation().is_enrolled()) {
            auto cloned = clone(ww);
            cloned->relation().enroll(rel, pos);
        } else {
            ww.relation().enroll(rel, pos);
        }
    }

    void
    constrain_quadratic(witness_wire& out, witness_wire& a, witness_wire& b) {
        auto *slot = quadratic_pool_.acquire();
        enroll_quadratic(a, slot, 0);
        enroll_quadratic(b, slot, 1);
        enroll_quadratic(out, slot, 2);
        // `slot` will be released only once when all three members are ready
    }

    template <IsWireExpr Expr>
    auto eval(Expr expr) {
        return expr.proxy_eval(*this);
    }

    managed_wire eval(const managed_wire& w) { return clone(*w.data()); }

    std::pair<wire_family, value_ptr>
    eval(const wire_randomness& r, util::sign sign, const managed_wire& w) {
        auto v = val_pool_.acquire_resource();
        switch (w.type()) {
        case wire_family::Instance: {
            auto *iw = static_cast<instance_wire *>(w.get());
            *v       = iw->data().val();
            policy_.apply_randomness(iw->data(), r, sign);
            return std::make_pair(wire_family::Instance, std::move(v));
        }
        case wire_family::Witness: {
            auto *ww = static_cast<witness_wire *>(w.get());
            *v       = ww->data().val();
            policy_.apply_randomness(ww->data(), r, sign);
            return std::make_pair(wire_family::Witness, std::move(v));
        }
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    template <IsWireExpr T, IsWireExpr V>
    managed_wire eval(wire_ops::add op, T&& e1, V&& e2) {
        return eval_impl(op, std::forward<T>(e1), std::forward<V>(e2));
    }

    std::pair<wire_family, value_ptr>
    eval(wire_ops::add,
         const wire_randomness& r,
         util::sign sign,
         IsWireExpr auto&& e1,
         IsWireExpr auto&& e2) {
        auto [t1, v1] = e1.proxy_eval(*this, r, sign);
        auto [t2, v2] = e2.proxy_eval(*this, r, sign);
        auto ret      = val_pool_.acquire_resource();
        wire_value::add(*ret, *v1, *v2);
        return std::make_pair(common_family_of(t1, t2), std::move(ret));
    }

    template <IsWireExpr T, IsWireExpr V>
    managed_wire eval(wire_ops::sub op, T&& e1, V&& e2) {
        return eval_impl(op, std::forward<T>(e1), std::forward<V>(e2));
    }

    std::pair<wire_family, value_ptr>
    eval(wire_ops::sub,
         const wire_randomness& r,
         util::sign sign,
         IsWireExpr auto&& e1,
         IsWireExpr auto&& e2) {
        auto&& [t1, v1] = e1.proxy_eval(*this, r, sign);
        auto&& [t2, v2] = e2.proxy_eval(*this, r, -sign);
        auto ret        = val_pool_.acquire_resource();
        wire_value::sub(*ret, *v1, *v2);
        return std::make_pair(common_family_of(t1, t2), std::move(ret));
    }

    template <IsWireExpr T>
    managed_wire
    eval(wire_ops::mulc op, T&& e1, wire_expr<wire_ops::u64_constant> k) {
        return eval_impl(op, std::forward<T>(e1), k);
    }

    std::pair<wire_family, value_ptr>
    eval(wire_ops::mulc,
         const wire_randomness& r,
         util::sign sign,
         IsWireExpr auto&& e1,
         wire_expr<wire_ops::u64_constant> k) {
        auto ret    = val_pool_.acquire_resource();
        *ret        = k.data();
        auto sr     = policy_.scale_randomness(r, *ret);
        auto [t, v] = e1.proxy_eval(*this, *sr, sign);
        wire_value::mul(*ret, *ret, *v);
        return std::make_pair(t, std::move(ret));
    }

    template <IsWireExpr T, IsWireExpr V>
    managed_wire eval(wire_ops::mul op, T&& e1, V&& e2) {
        const auto& v1 = e1.proxy_eval(*this);
        const auto& v2 = e2.proxy_eval(*this);

        wire_family t1 = v1.type();
        wire_family t2 = v2.type();

        if (t1 == wire_family::Instance && t2 == wire_family::Instance) {
            // Case 1: Both operands are instances, so we simply
            // create another instance wire
            auto iw = acquire_instance_wire();
            wire_value::mul(iw->data().val(), get_value(v1), get_value(v2));
            return managed_wire{std::move(iw)};
        } else if (t1 == wire_family::Witness && t2 == wire_family::Witness) {
            // Case 2: Both operands are witnesses, so we create a
            // witness wire and constrain quadratic relation
            auto ww = acquire_witness_wire();
            wire_value::mul(ww->data().val(), get_value(v1), get_value(v2));
            constrain_quadratic(*ww,
                                *static_cast<witness_wire *>(v1.get()),
                                *static_cast<witness_wire *>(v2.get()));
            return managed_wire{std::move(ww)};
        } else {
            // Case 3 & 4: One side is a witness while the other
            // side is an instance. Note this is not captured by
            // `mulc` since it's not a trivial constant.
            witness_wire *wv;
            instance_wire *iv;

            if (t1 == wire_family::Witness && t2 == wire_family::Instance) {
                wv = static_cast<witness_wire *>(v1.get());
                iv = static_cast<instance_wire *>(v2.get());
            } else if (t1 == wire_family::Instance &&
                       t2 == wire_family::Witness) {
                wv = static_cast<witness_wire *>(v2.get());
                iv = static_cast<instance_wire *>(v1.get());
            } else {
                throw std::logic_error("Unreachable");
            }

            auto ww = acquire_witness_wire();
            wire_value::mul(
                ww->data().val(), wv->data().val(), iv->data().val());
            auto r  = policy_.derive_linear_randomness();
            auto kr = policy_.scale_randomness(*r, iv->data().val());
            policy_.apply_randomness(ww->data(), *r, util::sign::negative());
            policy_.apply_randomness(wv->data(), *kr, util::sign::positive());

            return managed_wire{std::move(ww)};
        }
    }

    template <IsWireExpr T, IsWireExpr V>
    std::pair<wire_family, value_ptr>
    eval(wire_ops::mul op,
         const wire_randomness& r,
         util::sign sign,
         T&& e1,
         V&& e2) {
        auto w = eval(op, std::forward<T>(e1), std::forward<V>(e2));

        if (w.type() == wire_family::Witness) {
            policy_.apply_randomness(
                static_cast<witness_wire *>(w.get())->data(), r, sign);
        }

        auto v = val_pool_.acquire_resource();
        *v     = get_value(w);
        return std::make_pair(w.type(), std::move(v));
    }

    template <IsWireExpr T>
    managed_wire eval(wire_ops::shiftl op, T&& e1, uint32_t shift) {
        return eval_impl(op, std::forward<T>(e1), shift);
    }

    std::pair<wire_family, value_ptr>
    eval(wire_ops::shiftl,
         const wire_randomness& r,
         util::sign sign,
         IsWireExpr auto&& e1,
         uint32_t shift) {
        auto tmp = val_pool_.acquire_resource();
        *tmp     = 1u;
        tmp->shiftl(shift);
        auto sr     = policy_.scale_randomness(r, *tmp);
        auto [t, v] = e1.proxy_eval(*this, *sr, sign);
        wire_value::shiftl(*tmp, *v, shift);
        return std::make_pair(t, std::move(tmp));
    }

    // --------------------------------------------------

    unpacked_wire bit_decompose(managed_wire& w, size_t count) {
        switch (w.type()) {
        case wire_family::Instance:
            return bit_decompose(static_cast<const instance_wire *>(w.get()),
                                 count);
        case wire_family::Witness:
            return bit_decompose(static_cast<witness_wire *>(w.get()), count);
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    managed_wire bit_compose(unpacked_wire& bits) {
        switch (bits.type()) {
        case wire_family::Instance:
            return managed_wire{bit_compose_instance(bits)};
        case wire_family::Witness:
            return managed_wire{bit_compose_witness(bits)};
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    std::pair<managed_wire, managed_wire> idivide_qr(const managed_wire& x,
                                                     const managed_wire& y) {
        throw std::runtime_error("undefined idiv_qr");
    }

    managed_wire bitwise_eqz(const unpacked_wire& x) {
        const size_t num_bits = x.size();

        auto eqz = eval(~x[0]);
        for (size_t i = 1; i < num_bits; i++) {
            eqz = eval(eqz & ~x[i]);
        }

        return eqz;
    }

    managed_wire bitwise_eq(const unpacked_wire& x, const unpacked_wire& y) {
        assert(x.size() == y.size());
        const size_t num_bits = x.size();

        auto eq = eval(~(x[0] ^ y[0]));
        for (size_t i = 1; i < num_bits; i++) {
            eq = eval(eq & ~(x[i] ^ y[i]));
        }

        return eq;
    }

    std::pair<managed_wire, managed_wire>
    bitwise_gt(const unpacked_wire& x, const unpacked_wire& y, bool is_signed) {
        assert(x.size() == y.size());

        const size_t num_bits = x.size();
        const size_t msb      = num_bits - 1;

        managed_wire gt, eq;
        if (is_signed) {
            gt = eval(~x[msb] & y[msb]);
        } else {
            gt = eval(x[msb] & ~y[msb]);
        }

        eq = eval(~(x[msb] ^ y[msb]));
        for (int i = msb - 1; i >= 0; i--) {
            auto neq = eval(~(x[i] ^ y[i]));

            gt = eval(gt + (eq & x[i] & ~y[i]));
            eq = eval(eq & neq);
        }

        return std::make_pair(std::move(gt), std::move(eq));
    }

    void finalize() {
        if (!linear_.empty()) {
            policy_.process_linear(linear_);
            linear_.clear();
        }

        if (!quadratic_.empty()) {
            policy_.process_quadratic(quadratic_);
            quadratic_.clear();
        }

        policy_.finalize();
    }

private:
    template <IsWireOp Op, typename T, typename V>
    managed_wire eval_impl(Op op, T&& e1, V&& e2) {
        auto r    = policy_.derive_linear_randomness();
        auto sign = util::sign::positive();
        auto [t, v] =
            eval(op, *r, sign, std::forward<T>(e1), std::forward<V>(e2));

        switch (t) {
        case wire_family::Instance: {
            auto iw = acquire_instance_wire(*v);
            policy_.apply_randomness(iw->data(), *r, -sign);
            return managed_wire{std::move(iw)};
        }
        case wire_family::Witness: {
            auto ww = acquire_witness_wire(*v);
            policy_.apply_randomness(ww->data(), *r, -sign);
            return managed_wire{std::move(ww)};
        }
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    void retire_instance(instance_wire *w) { w->reset(); }

    void retire_witness(witness_wire *w) {
        if (w->relation().is_enrolled()) {
            auto *slot = w->relation().mark_ready(std::move(w->resource()));
            bool ready = slot != nullptr;
            if (ready) {
                quadratic_.emplace_back(std::move((*slot)[0]),
                                        std::move((*slot)[1]),
                                        std::move((*slot)[2]));
                quadratic_pool_.release(slot);

                if (quadratic_.size() >= policy_.message_size()) {
                    policy_.process_quadratic(quadratic_);
                    quadratic_.clear();
                }
            }
        } else {
            linear_.emplace_back(std::move(w->resource()));

            if (linear_.size() >= policy_.message_size()) {
                policy_.process_linear(linear_);
                linear_.clear();
            }
        }

        w->reset();
    }

    managed_wire clone_as_witness(const instance_wire& iw) {
        auto cloned = acquire_witness_wire(iw.data().val());
        auto r      = policy_.derive_linear_randomness();
        policy_.apply_randomness(iw.data(), *r, util::sign::positive());
        policy_.apply_randomness(cloned->data(), *r, util::sign::negative());
        return cloned;
    }

    instance_wire_ptr clone(const instance_wire& iw) {
        return acquire_instance_wire(iw.data().val());
    }

    witness_wire_ptr clone(witness_wire& ww) {
        auto cloned = acquire_witness_wire(ww.data().val());
        auto r      = policy_.derive_linear_randomness();
        policy_.apply_randomness(ww.data(), *r, util::sign::positive());
        policy_.apply_randomness(cloned->data(), *r, util::sign::negative());
        return cloned;
    }

    void apply_randomness(const managed_wire& w,
                          const wire_randomness& r,
                          util::sign s) {
        switch (w.type()) {
        case wire_family::Instance: {
            policy_.apply_randomness(
                static_cast<instance_wire *>(w.get())->data(), r, s);
            return;
        }
        case wire_family::Witness: {
            policy_.apply_randomness(
                static_cast<witness_wire *>(w.get())->data(), r, s);
            return;
        }
        default:
            throw std::logic_error("Unexpected wire type");
        }
    }

    unpacked_wire bit_decompose(const instance_wire *iw, size_t count) {
        unpacked_wire bits(wire_family::Instance);
        for (size_t i = 0; i < count; i++) {
            auto bit = acquire_instance_wire();
            iw->data().val().extract_bits(bit->data().val(), i, 1);
            bits.push_msb(managed_wire{std::move(bit)});
        }

        return bits;
    }

    unpacked_wire bit_decompose(witness_wire *src, size_t count) {
        unpacked_wire bits(wire_family::Witness);

        auto r = policy_.derive_linear_randomness();
        policy_.apply_randomness(src->data(), *r, util::sign::negative());
        for (size_t i = 0; i < count; i++) {
            auto bit = acquire_witness_wire();
            src->data().val().extract_bits(bit->data().val(), i, 1);
            policy_.apply_randomness(bit->data(), *r, util::sign::positive());
            r = policy_.scale_randomness(*r, wire_value{2u});

            auto b2 = clone(*bit);
            auto b3 = clone(*bit);

            constrain_quadratic(*bit, *b2, *b3);

            bits.push_msb(managed_wire{std::move(bit)});
        }

        return bits;
    }

    instance_wire_ptr bit_compose_instance(const unpacked_wire& bits) {
        auto sum = acquire_instance_wire();
        auto tmp = val_pool_.acquire_resource();

        for (size_t i = 0; i < bits.size(); i++) {
            auto *bit = static_cast<const instance_wire *>(bits[i].get());
            wire_value::shiftl(*tmp, bit->data().val(), i);
            wire_value::add(sum->data().val(), sum->data().val(), *tmp);
        }

        return sum;
    }

    witness_wire_ptr bit_compose_witness(unpacked_wire& bits) {
        auto sum = acquire_witness_wire();
        auto tmp = val_pool_.acquire_resource();
        auto r   = policy_.derive_linear_randomness();

        policy_.apply_randomness(sum->data(), *r, util::sign::positive());

        for (size_t i = 0; i < bits.size(); i++) {
            auto *bit = static_cast<witness_wire *>(bits[i].get());
            wire_value::shiftl(*tmp, bit->data().val(), i);
            wire_value::add(sum->data().val(), sum->data().val(), *tmp);
            policy_.apply_randomness(bit->data(), *r, util::sign::negative());
            r = policy_.scale_randomness(*r, wire_value{2u});
        }

        return sum;
    }

private:
    wire_policy policy_;

    value_pool_type val_pool_;
    instance_wire_pool_type inst_wire_pool_;
    witness_wire_pool_type wit_wire_pool_;
    quadratic_pool_type quadratic_pool_;

    // Policies consume these elements through lvalue references. Clearing a
    // completed batch therefore retains its backing allocation for reuse.
    std::vector<witness_ptr> linear_;
    std::vector<quadratic_type> quadratic_;
};

} // namespace ligero::core
